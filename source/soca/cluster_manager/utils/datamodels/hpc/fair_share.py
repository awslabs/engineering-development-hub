# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Queue fair share settings: the optional `fair_share` block of a queue type in
queue_mapping.yml, used when queue_mode is "fairshare".

Every key is optional. Unknown keys are refused (a typo would otherwise silently fall back to a
default), numbers must be real numbers (not booleans or strings), and bonuses/maluses must be
>= 0: a malus is the amount SUBTRACTED. A key set to null (`key: ~`) uses its default.

The scoring itself lives in utils/hpc/fair_share.py.
"""

import logging
from typing import Annotated, Any, Dict, List, Union

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# strict=True: int is accepted for a float, bool and numeric strings ("1") are refused.
Number = Annotated[float, Field(strict=True)]
NonNegativeNumber = Annotated[float, Field(strict=True, ge=0)]
StrictBool = Annotated[bool, Field(strict=True)]
InstanceTypePattern = Annotated[str, Field(strict=True, min_length=1)]


def _drop_nulls(data: Any) -> Any:
    """`key: ~` in YAML means "use the default", not "set to None"."""
    if Validators.is_dict(value=data):
        return {key: value for key, value in data.items() if value is not None}
    return data


class SocaHpcFairShareCapacityMalus(BaseModel):
    """
    Optional extra malus for each job holding capacity:
        nodes * (per_node + per_vcpu * vCPUs) * instance_type_multiplier
    """

    model_config = ConfigDict(extra="forbid")

    # True to hold back users holding many or large instances
    enabled: StrictBool = False
    # Malus per node held, whatever its size
    per_node: NonNegativeNumber = 0.0
    # Malus per vCPU held (vCPUs of the smallest instance type the job allows)
    per_vcpu: NonNegativeNumber = 0.5
    # Factor per instance type fnmatch pattern ("p5.*", "g6*"); the most specific (longest)
    # matching pattern wins, 1 when none matches
    instance_type_multipliers: Dict[InstanceTypePattern, NonNegativeNumber] = Field(
        default_factory=dict
    )

    @model_validator(mode="before")
    @classmethod
    def _use_defaults_for_nulls(cls, data: Any) -> Any:
        return _drop_nulls(data=data)


class SocaHpcFairShare(BaseModel):
    """
    Fair share settings for one queue type. The highest score is dispatched first:

        score = start_score
              - running_job_malus (+ capacity_malus)   per job holding capacity
              + queued_job_bonus
              + min(hours queued * queued_time_bonus_per_hour, queued_time_bonus_max)
              + priority_project_bonus (priority projects only)
                                                     per job waiting for capacity
    """

    model_config = ConfigDict(extra="forbid")

    # Score every user starts from at each dispatcher cycle (may be negative)
    start_score: Number = 1000.0
    # Subtracted for each job holding capacity (provisioning, provisioned or running)
    running_job_malus: NonNegativeNumber = 60.0
    # Added for each job waiting for capacity
    queued_job_bonus: NonNegativeNumber = 1.0
    # Added for each hour a job has been waiting, per waiting job
    queued_time_bonus_per_hour: NonNegativeNumber = 1.0
    # Cap on the waiting-time bonus of one job (168 = one week at 1 per hour)
    queued_time_bonus_max: NonNegativeNumber = 168.0
    # Exact project names (as reported by the scheduler) whose waiting jobs get
    # priority_project_bonus and go first for their user
    priority_projects: List[Annotated[str, Field(strict=True)]] = Field(default_factory=list)
    # Added for each waiting job of a priority project; removed once that job is dispatched
    priority_project_bonus: NonNegativeNumber = 500.0
    capacity_malus: SocaHpcFairShareCapacityMalus = Field(
        default_factory=SocaHpcFairShareCapacityMalus
    )

    @model_validator(mode="before")
    @classmethod
    def _use_defaults_for_nulls(cls, data: Any) -> Any:
        return _drop_nulls(data=data)

    @field_validator("priority_projects")
    @classmethod
    def _clean_priority_projects(cls, value: List[str]) -> List[str]:
        _cleaned = []
        for _project in value:
            _project = _project.strip()
            if not Validators.is_string_not_empty(value=_project):
                raise ValueError("project names must not be empty")
            if _project not in _cleaned:
                _cleaned.append(_project)
        return _cleaned

    @classmethod
    def from_config(cls, config: Union[dict, "SocaHpcFairShare", None]) -> SocaResponse:
        """
        Validate a queue's `fair_share` block (dict from YAML, an existing model, or None for
        the defaults). Returns SocaResponse(message=SocaHpcFairShare) or a SocaError listing
        every problem as `fair_share.<key>: <reason>`.
        """
        if config is None:
            return SocaResponse(success=True, message=cls())
        try:
            _settings = cls.model_validate(config)
        except ValidationError as err:
            _errors = "; ".join(
                f"fair_share.{'.'.join(str(_part) for _part in _error['loc'])}: {_error['msg']}"
                if _error["loc"]
                else f"fair_share: {_error['msg']}"
                for _error in err.errors()
            )
            logger.error("Invalid fair_share settings: %s", _errors)
            return SocaError.GENERIC_ERROR(helper=_errors)
        logger.debug("Fair share settings: %s", _settings)
        return SocaResponse(success=True, message=_settings)

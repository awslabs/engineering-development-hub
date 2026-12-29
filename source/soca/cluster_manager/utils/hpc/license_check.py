# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import logging
import re
import pathlib
import argparse
import os
from typing import Optional
from utils.response import SocaResponse
from utils.subprocess_client import SocaSubprocessClient
from utils.error import SocaError
from utils.cast import SocaCastEngine


logger = logging.getLogger("soca_logger")


class SocaLicenseQuery:
    """
    This class returns the number of available licenses for a given feature
    """

    def __init__(
        self,
        server: str,  # license endpoint
        port: int,  # license port
        feature: str,  # feature to check
        minus: Optional[
            int
        ] = 0,  # Prevent HPC to consume all license by keeping a reserved pool for local usage
    ):

        self._server = server
        self._port = port
        self._feature = feature
        self._minus = minus

    def flexlm(self, lmutil_path: str) -> SocaResponse:
        # Returns the AVAILABLE count only. The dispatcher's license gate reads
        # this value, so its contract is unchanged: (issued - minus) - in_use.
        _detail = self.flexlm_detail(lmutil_path=lmutil_path)
        if _detail.get("success") is False:
            return _detail
        return SocaResponse(success=True, message=_detail.get("message").get("available"))

    def flexlm_detail(self, lmutil_path: str) -> SocaResponse:
        """Same lmstat query as flexlm(), returning every number it reported
        instead of only the availability verdict.

        message = {"issued": int, "in_use": int, "reserved": int, "available": int}

        issued is the raw seat count the license server reported. reserved is
        the configured `minus` pool. available is what flexlm() returns, so a
        caller comparing the two is comparing the same arithmetic.
        """
        if not pathlib.Path(lmutil_path).exists():
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to find lmutil binary, {lmutil_path} does not seems to exist",
            )
        else:
            if not pathlib.Path(lmutil_path).is_file():
                return SocaError.GENERIC_ERROR(helper=f"{lmutil_path} is not a file")

            if not os.access(lmutil_path, os.X_OK):
                return SocaError.GENERIC_ERROR(
                    helper=f"{lmutil_path} is not executable. Run chmod +x {lmutil_path}"
                )

        _lmstat_output = SocaSubprocessClient(
            run_command=f"{lmutil_path} lmstat -a -c {self._port}@{self._server} -f {self._feature}"
        ).run()

        if _lmstat_output.get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper=f"Unable to run lmstat {_lmstat_output.get('message')}"
            )

        else:
            _output = _lmstat_output.get("message").get("stdout")
            logger.debug(f"Received lmstat output: {_lmstat_output}")
            _regex_license_in_use = re.search(
                r".*Total of(.*)licenses? in use.*", _output, re.MULTILINE
            )
            _regex_license_issued = re.search(
                r".*Total of(.*)licenses? issued;.*", _output, re.MULTILINE
            )

            if _regex_license_in_use:
                if (
                    _licenses_in_use := SocaCastEngine(
                        data=_regex_license_in_use.group(1).strip()
                    ).cast_as(int)
                ).get("success") is False:
                    return SocaError.GENERIC_ERROR(
                        helper=f"Unable to parse lmstat output {_output} for {_regex_license_in_use=}. Error {_licenses_in_use.get('message')}"
                    )
                else:
                    _licenses_in_use = _licenses_in_use.get("message")
            else:
                return SocaError.GENERIC_ERROR(
                    helper=f"Unable to parse lmstat output {_output} for {_regex_license_in_use=}"
                )

            if _regex_license_issued:
                if (
                    _licenses_issued := SocaCastEngine(
                        data=_regex_license_issued.group(1).strip()
                    ).cast_as(int)
                ).get("success") is False:
                    return SocaError.GENERIC_ERROR(
                        helper=f"Unable to parse lmstat output {_output} for {_regex_license_issued=}. Error {_licenses_issued.get('message')}"
                    )
                else:
                    _licenses_issued = _licenses_issued.get("message")
            else:
                return SocaError.GENERIC_ERROR(
                    helper=f"Unable to parse lmstat output {_output} for {_regex_license_in_use=}"
                )

            _issued_raw = _licenses_issued
            _reserved = self._minus if self._minus is not None else 0
            _licenses_issued = _issued_raw - _reserved

            return SocaResponse(
                success=True,
                message={
                    "issued": _issued_raw,
                    "in_use": _licenses_in_use,
                    "reserved": _reserved,
                    "available": _licenses_issued - _licenses_in_use,
                },
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-s", "--server", nargs="?", required=True, help="FlexLM hostname"
    )
    parser.add_argument("-p", "--port", nargs="?", required=True, help="FlexLM Port")
    parser.add_argument(
        "-f", "--feature", nargs="?", required=True, help="FlexLM Feature"
    )
    parser.add_argument(
        "-m",
        "--minus",
        nargs="?",
        help="Prevent HPC to consume all license by keeping a reserved pool for local usage",
    )

    args = parser.parse_args()
    _get_license = SocaLicenseQuery(
        server=args.server, port=args.port, feature=args.feature, minus=args.minus
    ).flexlm()

    print(_get_license.get("message"))

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

import contextlib
import glob
import os
import re
import secrets
import shlex
import shutil
import tempfile
import time
from datetime import datetime, timedelta, timezone

import click
import psycopg
from psycopg import sql

from commands.common import confirm, get_cluster_id, is_controller_instance, print_output
from commands.db.common import (
    _resolve_client,
    _resolve_db_cluster_identifier,
    get_cloudwatch_client,
    get_rds_client,
)
from utils.aws.secretsmanager_client import SocaSecret
from utils.cast import SocaCastEngine
from utils.config import SocaConfig, get_optional_config
from utils.datamodels.hpc.scheduler import SocaHpcSchedulerProvider, get_schedulers
from utils.error import SocaError
from utils.hpc.scheduler_command_builder import SocaHpcPBSJobCommandBuilder
from utils.response import SocaResponse
from utils.subprocess_client import SocaSubprocessClient, subprocess_message_as_dict
from utils.validators import Validators

FEATURE_FLAG_KEY = "/configuration/FeatureFlags/Hpc/ExternalDatastore"
RETENTION_KEY = "/system/scheduler/openpbs/external_datastore/backup_retention_days"
DEFAULT_RETENTION_DAYS = 14
ENGINE = "aurora-postgresql"
ENGINE_VERSION = "17.7"
MASTER_USERNAME = "pbsadmin"
PBS_DB_USER = "postgres"
PBS_DB_NAME = "pbs_datastore"
SECRET_ID = "PbsDatastoreSecret"
AURORA_PORT = 5432
LOCAL_PORT = 15007
PATCH_MARKER = b"PBS_DATA_SERVICE_RETRY_SECS"
TABLES = (
    "info",
    "server",
    "scheduler",
    "queue",
    "node",
    "mominfo_time",
    "resv",
    "job",
    "job_scr",
)
EXTERNAL_CONF = {
    "PBS_DATA_SERVICE_PORT": f"{AURORA_PORT}",
    "PBS_DATA_SERVICE_RETRY_SECS": "300",
    "PBS_DATA_SERVICE_SLOW_MS": "250",
    "PBS_DATA_SERVICE_STATS_SECS": "300",
}
CONF_KEYS = ("PBS_DATA_SERVICE_HOST",) + tuple(EXTERNAL_CONF)
DROPIN_NAME = "pbs-external-datastore.conf"
IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$")
MIN_ACU = 0.5
MAX_ACU = 256.0
DS_PASSWORD_ENV = "EDH_PBS_DS_PASSWORD"


@click.group()
def datastore():
    """[PREVIEW] Move the OpenPBS datastore to Aurora PostgreSQL and back."""
    pass


def conf_get(lines: list, key: str):
    for _line in lines:
        if _line.strip().startswith(f"{key}="):
            return _line.split("=", 1)[1].strip()
    return None


def conf_update(lines: list, values: dict, remove: tuple = ()) -> list:
    _drop = set(values) | set(remove)
    _kept = [
        _l if _l.endswith("\n") else f"{_l}\n"
        for _l in lines
        if _l.strip().split("=", 1)[0] not in _drop
    ]
    return _kept + [f"{_k}={_v}\n" for _k, _v in values.items()]


def set_listen_addresses(text: str, value: str) -> str:
    _new, _count = re.subn(
        r"(?m)^\s*#?\s*listen_addresses\s*=.*$",
        f"listen_addresses = '{value}'",
        text,
        count=1,
    )
    return _new if _count else text.rstrip("\n") + f"\nlisten_addresses = '{value}'\n"


def datastore_cluster_identifier(cluster_id: str, scheduler_identifier: str) -> str:
    _identifier = f"{cluster_id}-pbs-{scheduler_identifier}".lower()
    if not IDENTIFIER_RE.match(_identifier) or Validators.is_string_length_greater_than(
        value=_identifier, number=60
    ):
        print_output(
            message=f"{_identifier} is not a valid RDS identifier",
            error=True,
        )
    return _identifier


def _fail(message: str):
    print_output(message=message, error=True)


def _run(command: list, env: dict = None, input: str = None, timeout: int = 300) -> SocaResponse:
    _env = os.environ.copy()
    if env:
        _env.update(env)
    _result = SocaSubprocessClient(run_command=shlex.join(command)).run(
        env=_env, input=input, timeout=timeout, non_fatal_rcs=[0]
    )
    if _result.get("success") is not True:
        _stderr = subprocess_message_as_dict(message=_result.get("message")).get("stderr") or ""
        return SocaError.GENERIC_ERROR(
            helper=f"{os.path.basename(command[0])} failed: {_stderr.strip()[-500:]}"
        )
    return SocaResponse(success=True, message=_result.get("message").get("stdout") or "")


@contextlib.contextmanager
def _pgpass(password: str):
    _fd, _path = tempfile.mkstemp(prefix="edh-pgpass-")
    try:
        with os.fdopen(_fd, "w") as _f:
            _f.write(f"*:*:*:*:{password}\n")
        yield _path
    finally:
        os.remove(_path)


class PbsPaths:
    def __init__(self, scheduler_identifier: str):
        _schedulers = get_schedulers(scheduler_identifiers=[scheduler_identifier])
        if not _schedulers:
            _fail(message=f"Scheduler {scheduler_identifier} not found")
        _scheduler = _schedulers[0]
        if _scheduler.provider != SocaHpcSchedulerProvider.OPENPBS:
            _fail(message=f"{scheduler_identifier} is {_scheduler.provider.value}, not openpbs")
        self.scheduler_info = _scheduler
        self.identifier = scheduler_identifier
        self.pbs_exec = _scheduler.pbs_configuration.pbs_exec
        self.pbs_home = _scheduler.pbs_configuration.pbs_home
        self.conf_file = f"{self.pbs_exec}/pbs.conf"
        self.unit = f"edh_scheduler_{scheduler_identifier}"
        self.dropin = f"/etc/systemd/system/{self.unit}.service.d/{DROPIN_NAME}"
        self.datastore_conf = f"{self.pbs_home}/datastore/postgresql.conf"
        self.db_user_file = f"{self.pbs_home}/server_priv/db_user"

    def read_conf(self) -> list:
        with open(self.conf_file) as _f:
            return _f.readlines()

    def write_conf(self, lines: list):
        _tmp = f"{self.conf_file}.tmp"
        with open(_tmp, "w") as _f:
            _f.writelines(lines)
        shutil.copymode(self.conf_file, _tmp)
        os.replace(_tmp, self.conf_file)

    def env(self) -> dict:
        return {
            "PBS_CONF_FILE": self.conf_file,
            "PBS_EXEC": self.pbs_exec,
            "PBS_HOME": self.pbs_home,
        }

    def is_patched(self) -> bool:
        for _lib in glob.glob(f"{self.pbs_exec}/lib/libpbs.so*"):
            if os.path.isfile(_lib) and not os.path.islink(_lib):
                with open(_lib, "rb") as _f:
                    if PATCH_MARKER in _f.read():
                        return True
        return False


def _preflight(paths: PbsPaths):
    if not is_controller_instance():
        _fail(message="This command can only be executed from the EDH controller host")
    if os.geteuid() != 0:
        _fail(message="This command must run as root")
    if not paths.is_patched():
        _fail(message=f"{paths.pbs_exec} lacks the external datastore patch")
    with open(paths.db_user_file) as _f:
        _db_user = _f.read().strip()
    if _db_user != PBS_DB_USER:
        _fail(message=f"{paths.db_user_file} is {_db_user}, expected {PBS_DB_USER}")


def backup_retention_days(value) -> int:
    if value is None:
        return DEFAULT_RETENTION_DAYS
    _cast = SocaCastEngine(data=value).cast_as(expected_type=int)
    if _cast.get("success") is not True:
        _fail(message=f"{RETENTION_KEY} must be an integer from 1 to 35, received {value!r}")
    _days = _cast.get("message")
    if not 1 <= _days <= 35:
        _fail(message=f"{RETENTION_KEY} must be from 1 to 35, received {_days}")
    return _days


def _retention_days() -> int:
    _value = get_optional_config(key=RETENTION_KEY)
    if _value.get("success") is False:
        _fail(message=f"Unable to read {RETENTION_KEY}: {_value.get('message')}")
    return backup_retention_days(value=_value.get("message"))


def _feature_enabled() -> bool:
    _flag = get_optional_config(key=FEATURE_FLAG_KEY, return_as=bool)
    if _flag.get("success") is False:
        _fail(message=f"Unable to read {FEATURE_FLAG_KEY}: {_flag.get('message')}")
    return _flag.get("message") is True


def _stop_pbs(paths: PbsPaths) -> SocaResponse:
    _run(command=["systemctl", "stop", paths.unit], timeout=360)
    for _ in range(60):
        _probe = SocaSubprocessClient(run_command="pgrep -f pbs_server.bin").run(
            non_fatal_rcs=[0, 1]
        )
        if _probe.get("success") is True and _probe.get("message").get("returncode") == 1:
            return SocaResponse(success=True, message="pbs_server stopped")
        time.sleep(1)
    return SocaError.GENERIC_ERROR(helper="pbs_server still running 60 s after stop")


def _start_pbs(paths: PbsPaths, expect_host: str = None) -> SocaResponse:
    _log = f"{paths.pbs_home}/server_logs/{datetime.now().strftime('%Y%m%d')}"
    _offset = os.path.getsize(_log) if os.path.exists(_log) else 0
    _run(command=["systemctl", "daemon-reload"])
    _run(command=["systemctl", "start", paths.unit], timeout=360)
    _qstat = SocaHpcPBSJobCommandBuilder(scheduler_info=paths.scheduler_info).qstat(args="-B")
    for _ in range(90):
        if SocaSubprocessClient(run_command=_qstat).run(non_fatal_rcs=[0]).get("success") is True:
            break
        time.sleep(2)
    else:
        return SocaError.GENERIC_ERROR(helper="pbs_server did not answer qstat within 180 s")
    if expect_host:
        _seen = ""
        if os.path.exists(_log):
            with open(_log) as _f:
                _f.seek(_offset)
                _seen = _f.read()
        if f"connected to PBS dataservice@{expect_host}" not in _seen:
            return SocaError.GENERIC_ERROR(helper=f"pbs_server is not connected to {expect_host}")
    return SocaResponse(success=True, message="pbs_server started")


def _dataservice(paths: PbsPaths, action: str) -> SocaResponse:
    return _run(command=[f"{paths.pbs_exec}/sbin/pbs_dataservice", action], env=paths.env())


def _ds_password(paths: PbsPaths, password: str, env: dict) -> SocaResponse:
    return _run(
        command=["bash", "-c", f'exec "$0" "${DS_PASSWORD_ENV}"', f"{paths.pbs_exec}/sbin/pbs_ds_password"],
        env={**env, DS_PASSWORD_ENV: password},
    )


def _set_ds_password(paths: PbsPaths, password: str) -> SocaResponse:
    return _ds_password(paths=paths, password=password, env=paths.env())


def _write_ds_password_file(paths: PbsPaths, password: str) -> SocaResponse:
    # with a data service host set, pbs_ds_password writes the file and skips the database
    return _ds_password(
        paths=paths,
        password=password,
        env={**paths.env(), "PBS_DATA_SERVICE_HOST": "file-only"},
    )


def _local_connect(password: str):
    return psycopg.connect(
        host="/var/run/postgresql",
        port=LOCAL_PORT,
        dbname=PBS_DB_NAME,
        user=PBS_DB_USER,
        password=password,
    )


def _aurora_connect(host: str, user: str, password: str, dbname: str):
    return psycopg.connect(
        host=host,
        port=AURORA_PORT,
        dbname=dbname,
        user=user,
        password=password,
        sslmode="require",
        connect_timeout=15,
    )


def _copy_tables(source, target) -> SocaResponse:
    _counts = {}
    with target.cursor() as _tcur:
        _tcur.execute(
            "TRUNCATE " + ", ".join(f"pbs.{_t}" for _t in TABLES)
        )
        for _table in TABLES:
            with source.cursor().copy(f"COPY pbs.{_table} TO STDOUT") as _out:
                with _tcur.copy(f"COPY pbs.{_table} FROM STDIN") as _in:
                    for _chunk in _out:
                        _in.write(_chunk)
    target.commit()
    for _table in TABLES:
        _src = source.execute(f"SELECT count(*) FROM pbs.{_table}").fetchone()[0]
        _dst = target.execute(f"SELECT count(*) FROM pbs.{_table}").fetchone()[0]
        if _src != _dst:
            return SocaError.GENERIC_ERROR(
                helper=f"pbs.{_table}: {_src} rows read, {_dst} rows written"
            )
        _counts[_table] = _dst
    return SocaResponse(success=True, message=_counts)


def _describe_cluster(rds, identifier: str):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=identifier)["DBClusters"][0]
    except rds.exceptions.DBClusterNotFoundFault:
        return None


def _secret_id(scheduler_identifier: str) -> str:
    return f"{SECRET_ID}-{scheduler_identifier}"


def _get_secret(scheduler_identifier: str) -> dict:
    _id = _secret_id(scheduler_identifier=scheduler_identifier)
    _secret = SocaSecret(secret_id=_id).get_secret()
    if _secret.get("success") is True:
        return _secret.get("message")
    if "ResourceNotFoundException" in f"{_secret.get('message')}":
        return {}
    _fail(message=f"Unable to read {_id}: {_secret.get('message')}")


def _ensure_secret(cluster_id: str, scheduler_identifier: str, identifier: str) -> dict:
    _id = _secret_id(scheduler_identifier=scheduler_identifier)
    _current = _get_secret(scheduler_identifier=scheduler_identifier)
    _value = {
        "master_username": MASTER_USERNAME,
        "master_password": _current.get("master_password") or secrets.token_hex(32),
        "username": PBS_DB_USER,
        "password": _current.get("password") or secrets.token_hex(32),
        "local_password": _current.get("local_password") or secrets.token_hex(24),
        "cluster_identifier": identifier,
    }
    if _value != _current:
        _write = SocaSecret(secret_id=_id).create_or_update_secret(
            secret_value=_value,
            description="OpenPBS external datastore credentials",
            tags=[{"Key": "edh:ClusterId", "Value": cluster_id}],
        )
        if _write.get("success") is False:
            _fail(message=f"Unable to write {_id}: {_write.get('message')}")
    return _value


def _ensure_cluster(rds, cluster_id: str, scheduler_identifier: str, identifier: str, creds: dict, min_acu: float, max_acu: float) -> str:
    _tags = [
        {"Key": "edh:ClusterId", "Value": cluster_id},
        {"Key": "edh:SchedulerIdentifier", "Value": scheduler_identifier},
        {"Key": "Name", "Value": identifier},
    ]
    _existing = _describe_cluster(rds=rds, identifier=identifier)
    if _existing is not None:
        _scaling = _existing.get("ServerlessV2ScalingConfiguration") or {}
        if (_scaling.get("MinCapacity"), _scaling.get("MaxCapacity")) != (min_acu, max_acu):
            click.echo(
                f"{identifier} exists with {_scaling.get('MinCapacity')}-{_scaling.get('MaxCapacity')} ACU; "
                f"--min-acu {min_acu} --max-acu {max_acu} not applied"
            )
    if _existing is None:
        _source = _describe_cluster(rds=rds, identifier=_resolve_db_cluster_identifier())
        if _source is None:
            _fail(message="The EDH Aurora database cluster was not found; an Aurora database provider is required")
        _params = {
            "DBClusterIdentifier": identifier,
            "Engine": ENGINE,
            "EngineVersion": ENGINE_VERSION,
            "MasterUsername": creds["master_username"],
            "MasterUserPassword": creds["master_password"],
            "DBSubnetGroupName": _source.get("DBSubnetGroup"),
            "VpcSecurityGroupIds": [
                _sg.get("VpcSecurityGroupId") for _sg in _source.get("VpcSecurityGroups", [])
            ],
            "StorageEncrypted": True,
            "ServerlessV2ScalingConfiguration": {"MinCapacity": min_acu, "MaxCapacity": max_acu},
            "BackupRetentionPeriod": _retention_days(),
            "PreferredMaintenanceWindow": _source.get("PreferredMaintenanceWindow"),
            "DeletionProtection": _source.get("DeletionProtection", True),
            "CopyTagsToSnapshot": True,
            "Tags": _tags,
        }
        if _source.get("KmsKeyId"):
            _params["KmsKeyId"] = _source.get("KmsKeyId")
        click.echo(f"Creating Aurora cluster {identifier} ({ENGINE} {ENGINE_VERSION})")
        try:
            rds.create_db_cluster(**{_k: _v for _k, _v in _params.items() if _v is not None})
        except Exception as err:
            _fail(message=f"Unable to create Aurora cluster {identifier}: {err}")

    _members = {
        _m.get("DBInstanceIdentifier")
        for _m in _describe_cluster(rds=rds, identifier=identifier).get("DBClusterMembers", [])
    }
    for _tier in (1, 2):
        _instance = f"{identifier}-{_tier}"
        if _instance not in _members:
            click.echo(f"Creating instance {_instance}")
            try:
                rds.create_db_instance(
                    DBInstanceIdentifier=_instance,
                    DBClusterIdentifier=identifier,
                    Engine=ENGINE,
                    DBInstanceClass="db.serverless",
                    AutoMinorVersionUpgrade=False,
                    EnablePerformanceInsights=True,
                    PerformanceInsightsRetentionPeriod=7,
                    PromotionTier=_tier,
                    PubliclyAccessible=False,
                    Tags=_tags,
                )
            except Exception as err:
                _fail(message=f"Unable to create Aurora instance {_instance}: {err}")
    click.echo("Waiting for both instances to become available")
    for _tier in (1, 2):
        try:
            rds.get_waiter("db_instance_available").wait(
                DBInstanceIdentifier=f"{identifier}-{_tier}",
                WaiterConfig={"Delay": 30, "MaxAttempts": 80},
            )
        except Exception as err:
            _fail(message=f"{identifier}-{_tier} did not become available: {err}")
    return _describe_cluster(rds=rds, identifier=identifier).get("Endpoint")


def _prepare_database(endpoint: str, creds: dict):
    with _aurora_connect(
        host=endpoint, user=creds["master_username"], password=creds["master_password"], dbname="postgres"
    ) as _conn:
        _conn.autocommit = True
        _role = sql.Identifier(PBS_DB_USER)
        _exists = _conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname = %s", (PBS_DB_USER,)
        ).fetchone()
        _verb = "ALTER" if _exists else "CREATE"
        _conn.execute(
            sql.SQL("{} ROLE {} LOGIN PASSWORD {}").format(
                sql.SQL(_verb), _role, sql.Literal(creds["password"])
            )
        )
        if not _conn.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s", (PBS_DB_NAME,)
        ).fetchone():
            _conn.execute(sql.SQL("GRANT {} TO CURRENT_USER").format(_role))
            _conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(PBS_DB_NAME), _role
                )
            )
            _conn.execute(sql.SQL("REVOKE {} FROM CURRENT_USER").format(_role))
    with _aurora_connect(
        host=endpoint, user=creds["master_username"], password=creds["master_password"], dbname=PBS_DB_NAME
    ) as _conn:
        _conn.autocommit = True
        _conn.execute("CREATE EXTENSION IF NOT EXISTS hstore")


def _load_schema(endpoint: str, creds: dict) -> SocaResponse:
    with _aurora_connect(
        host=endpoint, user=PBS_DB_USER, password=creds["password"], dbname=PBS_DB_NAME
    ) as _conn:
        if _conn.execute(
            "SELECT 1 FROM information_schema.schemata WHERE schema_name = 'pbs'"
        ).fetchone():
            return SocaResponse(success=True, message="pbs schema present")
    _pg_dump = shutil.which("pg_dump")
    _psql = shutil.which("psql")
    if not _pg_dump or not _psql:
        return SocaError.GENERIC_ERROR(helper="pg_dump and psql are required")
    with _pgpass(password=creds["local_password"]) as _passfile:
        _schema = _run(
            command=[_pg_dump, "-h", "/var/run/postgresql", "-p", f"{LOCAL_PORT}", "-U", PBS_DB_USER,
                     "-d", PBS_DB_NAME, "-n", "pbs", "--schema-only", "--no-owner", "--no-acl"],
            env={"PGPASSFILE": _passfile},
        )
    if _schema.get("success") is not True:
        return _schema
    with _pgpass(password=creds["password"]) as _passfile:
        return _run(
            command=[_psql, "-v", "ON_ERROR_STOP=1", "-q", "-h", endpoint, "-p", f"{AURORA_PORT}",
                     "-U", PBS_DB_USER, "-d", PBS_DB_NAME],
            env={"PGPASSFILE": _passfile, "PGSSLMODE": "require"},
            input=_schema.get("message"),
        )


def _write_dropin(paths: PbsPaths):
    os.makedirs(os.path.dirname(paths.dropin), exist_ok=True)
    with open(paths.dropin, "w") as _f:
        _f.write('[Service]\nEnvironment="PGSSLMODE=require"\n')


def _set_local_listen(paths: PbsPaths, value: str):
    with open(paths.datastore_conf) as _f:
        _text = _f.read()
    with open(paths.datastore_conf, "w") as _f:
        _f.write(set_listen_addresses(text=_text, value=value))


def _switch_to_local(paths: PbsPaths, local_password: str) -> SocaResponse:
    paths.write_conf(lines=conf_update(lines=paths.read_conf(), values={}, remove=CONF_KEYS))
    _set_local_listen(paths=paths, value="*")
    if os.path.exists(paths.dropin):
        os.remove(paths.dropin)
    return _write_ds_password_file(paths=paths, password=local_password)


def _switch_to_external(paths: PbsPaths, host: str, password: str) -> SocaResponse:
    _values = {"PBS_DATA_SERVICE_HOST": host, **EXTERNAL_CONF}
    paths.write_conf(lines=conf_update(lines=paths.read_conf(), values=_values))
    _written = _write_ds_password_file(paths=paths, password=password)
    if _written.get("success") is not True:
        return _written
    _set_local_listen(paths=paths, value="")
    _write_dropin(paths=paths)
    return SocaResponse(success=True, message=host)


def _last_log_lines(paths: PbsPaths, pattern: str, count: int) -> list:
    _log = f"{paths.pbs_home}/server_logs/{datetime.now().strftime('%Y%m%d')}"
    if not os.path.exists(_log):
        return []
    with open(_log, errors="replace") as _f:
        return [_l.rstrip() for _l in _f if pattern in _l][-count:]


def _copy_between(source_connect, target_connect) -> SocaResponse:
    try:
        with source_connect() as _src, target_connect() as _dst:
            return _copy_tables(source=_src, target=_dst)
    except Exception as err:
        return SocaError.GENERIC_ERROR(helper=f"Unable to copy pbs tables: {err}")


def _move_to_external(paths: PbsPaths, endpoint: str, creds: dict) -> SocaResponse:
    try:
        for _step in (
            lambda: _dataservice(paths=paths, action="start"),
            lambda: _load_schema(endpoint=endpoint, creds=creds),
        ):
            _done = _step()
            if _done.get("success") is not True:
                return _done
        _counts = _copy_between(
            source_connect=lambda: _local_connect(password=creds["local_password"]),
            target_connect=lambda: _aurora_connect(
                host=endpoint, user=PBS_DB_USER, password=creds["password"], dbname=PBS_DB_NAME
            ),
        )
        if _counts.get("success") is not True:
            return _counts
        _stopped = _dataservice(paths=paths, action="stop")
        if _stopped.get("success") is not True:
            return _stopped
        click.echo(f"Copied rows: {_counts.get('message')}")
        _switched = _switch_to_external(paths=paths, host=endpoint, password=creds["password"])
        if _switched.get("success") is not True:
            return _switched
        return _start_pbs(paths=paths, expect_host=endpoint)
    except Exception as err:
        return SocaError.GENERIC_ERROR(helper=f"{err}")


def _move_to_local(paths: PbsPaths, host: str, creds: dict) -> SocaResponse:
    try:
        _switched = _switch_to_local(paths=paths, local_password=creds["local_password"])
        if _switched.get("success") is not True:
            return _switched
        _started = _dataservice(paths=paths, action="start")
        if _started.get("success") is not True:
            return _started
        _counts = _copy_between(
            source_connect=lambda: _aurora_connect(
                host=host, user=PBS_DB_USER, password=creds["password"], dbname=PBS_DB_NAME
            ),
            target_connect=lambda: _local_connect(password=creds["local_password"]),
        )
        if _counts.get("success") is not True:
            return _counts
        _stopped = _dataservice(paths=paths, action="stop")
        if _stopped.get("success") is not True:
            return _stopped
        click.echo(f"Copied rows: {_counts.get('message')}")
        return _start_pbs(paths=paths)
    except Exception as err:
        return SocaError.GENERIC_ERROR(helper=f"{err}")


def _check_acu_range(min_acu: float, max_acu: float):
    if not MIN_ACU <= min_acu <= max_acu <= MAX_ACU:
        _fail(message=f"--min-acu and --max-acu must satisfy {MIN_ACU} <= min <= max <= {MAX_ACU}")


def _current_acu(instance: str):
    _client = get_cloudwatch_client()
    if _client.get("success") is not True:
        return None
    _now = datetime.now(timezone.utc)
    try:
        _points = _client.get("message").get_metric_statistics(
            Namespace="AWS/RDS",
            MetricName="ServerlessDatabaseCapacity",
            Dimensions=[{"Name": "DBInstanceIdentifier", "Value": instance}],
            StartTime=_now - timedelta(minutes=10),
            EndTime=_now,
            Period=300,
            Statistics=["Average"],
        ).get("Datapoints", [])
    except Exception:
        return None
    if not _points:
        return None
    return round(max(_points, key=lambda _p: _p["Timestamp"])["Average"], 2)


def _halt_for_rollback(paths: PbsPaths):
    _stop_pbs(paths=paths)
    _dataservice(paths=paths, action="stop")


@datastore.command()
@click.option("-n", "--scheduler-identifier", required=True, help="OpenPBS scheduler identifier")
@click.option("--output", default="text", type=click.Choice(["text", "json", "yaml"]))
def status(scheduler_identifier, output):
    """Show where the OpenPBS datastore lives and its recent latency."""
    _paths = PbsPaths(scheduler_identifier=scheduler_identifier)
    _host = conf_get(lines=_paths.read_conf(), key="PBS_DATA_SERVICE_HOST")
    _identifier = datastore_cluster_identifier(
        cluster_id=get_cluster_id(), scheduler_identifier=scheduler_identifier
    )
    _rds = _resolve_client(response=get_rds_client())
    _cluster = _describe_cluster(rds=_rds, identifier=_identifier)
    _report = {
        "scheduler": scheduler_identifier,
        "feature_flag": _feature_enabled(),
        "patched_build": _paths.is_patched(),
        "mode": "external" if _host else "local",
        "pbs_data_service_host": _host,
        "aurora_cluster": None,
        "connection_log": _last_log_lines(paths=_paths, pattern="dataservice", count=3),
        "latency_log": _last_log_lines(paths=_paths, pattern="db_latency", count=3),
    }
    if _cluster:
        _report["aurora_cluster"] = {
            "identifier": _identifier,
            "status": _cluster.get("Status"),
            "engine_version": _cluster.get("EngineVersion"),
            "endpoint": _cluster.get("Endpoint"),
            "min_acu": (_cluster.get("ServerlessV2ScalingConfiguration") or {}).get("MinCapacity"),
            "max_acu": (_cluster.get("ServerlessV2ScalingConfiguration") or {}).get("MaxCapacity"),
            "members": [
                {
                    "instance": _m.get("DBInstanceIdentifier"),
                    "writer": _m.get("IsClusterWriter"),
                    "current_acu": _current_acu(instance=_m.get("DBInstanceIdentifier")),
                }
                for _m in _cluster.get("DBClusterMembers", [])
            ],
        }
    print_output(message=_report, output="json" if output == "text" else output)


@datastore.command()
@click.option("-n", "--scheduler-identifier", required=True, help="OpenPBS scheduler identifier")
@click.option("--min-acu", default=0.5, type=float, show_default=True, help="Aurora Serverless v2 minimum capacity")
@click.option("--max-acu", default=4.0, type=float, show_default=True, help="Aurora Serverless v2 maximum capacity")
@click.option("--force", is_flag=True, default=False, help="Skip confirmation")
def enable(scheduler_identifier, min_acu, max_acu, force):
    """Move the OpenPBS datastore to a dedicated Aurora cluster.

    Creates the cluster when absent, stops pbs_server, copies every pbs table,
    then restarts pbs_server against Aurora. Running jobs are not affected.
    """
    _check_acu_range(min_acu=min_acu, max_acu=max_acu)
    _paths = PbsPaths(scheduler_identifier=scheduler_identifier)
    _preflight(paths=_paths)
    if not _feature_enabled():
        _fail(message=f"{FEATURE_FLAG_KEY} is not true")
    if conf_get(lines=_paths.read_conf(), key="PBS_DATA_SERVICE_HOST"):
        print_output(message=f"{scheduler_identifier} already uses an external datastore")
        return

    _cluster_id = get_cluster_id()
    _identifier = datastore_cluster_identifier(
        cluster_id=_cluster_id, scheduler_identifier=scheduler_identifier
    )
    if not force and not confirm(
        prompt=f"Move the {scheduler_identifier} datastore to Aurora cluster {_identifier}? pbs_server stops for 1-3 minutes"
    ):
        return

    _rds = _resolve_client(response=get_rds_client())
    _creds = _ensure_secret(
        cluster_id=_cluster_id, scheduler_identifier=scheduler_identifier, identifier=_identifier
    )
    _endpoint = _ensure_cluster(
        rds=_rds,
        cluster_id=_cluster_id,
        scheduler_identifier=scheduler_identifier,
        identifier=_identifier,
        creds=_creds,
        min_acu=min_acu,
        max_acu=max_acu,
    )
    try:
        _prepare_database(endpoint=_endpoint, creds=_creds)
    except Exception as err:
        _fail(message=f"Unable to prepare {PBS_DB_NAME} on {_endpoint}: {err}")

    click.echo(f"Stopping {_paths.unit}")
    _stopped = _stop_pbs(paths=_paths)
    if _stopped.get("success") is not True:
        _start_pbs(paths=_paths)
        _fail(message=f"Unable to stop {_paths.unit}: {_stopped.get('message')}")
    _password = _set_ds_password(paths=_paths, password=_creds["local_password"])
    if _password.get("success") is not True:
        _start_pbs(paths=_paths)
        _fail(message=f"Unable to set the local datastore password: {_password.get('message')}")

    _moved = _move_to_external(paths=_paths, endpoint=_endpoint, creds=_creds)
    if _moved.get("success") is not True:
        click.echo(f"Enable failed: {_moved.get('message')}. Restoring the local datastore", err=True)
        _halt_for_rollback(paths=_paths)
        _switch_to_local(paths=_paths, local_password=_creds["local_password"])
        _start_pbs(paths=_paths)
        _fail(message=f"{scheduler_identifier} remains on the local datastore")

    print_output(
        message=f"{scheduler_identifier} datastore is on {_endpoint} (Aurora cluster {_identifier})"
    )


@datastore.command()
@click.option("-n", "--scheduler-identifier", required=True, help="OpenPBS scheduler identifier")
@click.option("--force", is_flag=True, default=False, help="Skip confirmation")
def disable(scheduler_identifier, force):
    """Move the OpenPBS datastore back to the controller.

    Copies every pbs table from Aurora to the local datastore. The Aurora
    cluster is left in place.
    """
    _paths = PbsPaths(scheduler_identifier=scheduler_identifier)
    _preflight(paths=_paths)
    _host = conf_get(lines=_paths.read_conf(), key="PBS_DATA_SERVICE_HOST")
    if not _host:
        print_output(message=f"{scheduler_identifier} already uses the local datastore")
        return
    _creds = _get_secret(scheduler_identifier=scheduler_identifier)
    if not _creds.get("password") or not _creds.get("local_password"):
        _fail(message=f"{_secret_id(scheduler_identifier=scheduler_identifier)} is missing credentials")
    if not force and not confirm(
        prompt=f"Move the {scheduler_identifier} datastore from {_host} back to the controller? pbs_server stops for 1-3 minutes"
    ):
        return

    click.echo(f"Stopping {_paths.unit}")
    _stopped = _stop_pbs(paths=_paths)
    if _stopped.get("success") is not True:
        _start_pbs(paths=_paths, expect_host=_host)
        _fail(message=f"Unable to stop {_paths.unit}: {_stopped.get('message')}")

    _moved = _move_to_local(paths=_paths, host=_host, creds=_creds)
    if _moved.get("success") is not True:
        click.echo(f"Disable failed: {_moved.get('message')}. Returning to {_host}", err=True)
        _halt_for_rollback(paths=_paths)
        _switch_to_external(paths=_paths, host=_host, password=_creds["password"])
        _start_pbs(paths=_paths, expect_host=_host)
        _fail(message=f"{scheduler_identifier} remains on {_host}")

    print_output(
        message=f"{scheduler_identifier} datastore is on the controller. Aurora cluster {_creds.get('cluster_identifier')} is unchanged"
    )


@datastore.command(name="set")
@click.option("-n", "--scheduler-identifier", required=True, help="OpenPBS scheduler identifier")
@click.option("--min-acu", type=float, help="Aurora Serverless v2 minimum capacity")
@click.option("--max-acu", type=float, help="Aurora Serverless v2 maximum capacity")
def set_capacity(scheduler_identifier, min_acu, max_acu):
    """Change the Aurora Serverless v2 capacity range. Applied online."""
    if not is_controller_instance():
        _fail(message="This command can only be executed from the EDH controller host")
    if min_acu is None and max_acu is None:
        _fail(message="Specify --min-acu, --max-acu or both")
    _identifier = datastore_cluster_identifier(
        cluster_id=get_cluster_id(), scheduler_identifier=scheduler_identifier
    )
    _rds = _resolve_client(response=get_rds_client())
    _cluster = _describe_cluster(rds=_rds, identifier=_identifier)
    if _cluster is None:
        _fail(message=f"Aurora cluster {_identifier} not found")
    _scaling = _cluster.get("ServerlessV2ScalingConfiguration") or {}
    _min = _scaling.get("MinCapacity") if min_acu is None else min_acu
    _max = _scaling.get("MaxCapacity") if max_acu is None else max_acu
    _check_acu_range(min_acu=_min, max_acu=_max)
    try:
        _rds.modify_db_cluster(
            DBClusterIdentifier=_identifier,
            ServerlessV2ScalingConfiguration={"MinCapacity": _min, "MaxCapacity": _max},
            ApplyImmediately=True,
        )
    except Exception as err:
        _fail(message=f"Unable to modify {_identifier}: {err}")
    print_output(message=f"{_identifier} capacity set to {_min}-{_max} ACU")

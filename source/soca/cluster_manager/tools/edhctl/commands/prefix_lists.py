# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
edhctl prefix-lists -- read and edit the managed prefix lists this cluster owns.

An EDH administrator may have no AWS console, so the only way to change a prefix
list entry was the console or a raw EC2 call. Both skip any cluster-side check
and leave no record. Live clusters already show the result: entries added by
hand for travel, one of them labeled as such.

WHAT THIS COMMAND CAN SEE. Lists tagged edh:ClusterId for this cluster, and
nothing else. One tag-filtered Describe, never an account enumeration. A
customer's own list passed to the installer as --prefix-list-id carries none of
EDH's tags, so it is invisible here and that is correct -- the customer owns it,
not EDH.

THE LISTS, AND WHO OWNS THEIR ENTRIES. This is the distinction the command is
built around, because it decides whether an edit is a repair or a mistake.

  <cluster>-Clients-IP_V4 / -IP_V6   max 16
      The --client-ip allowlist. Every client-facing ingress rule points at it:
      ALB 80 and 443, the login node SSH port on both the NLB and the node, the
      configured additional_ports, and the DCV frontend NLB under
      Config.dcv.high_scale. The operator owns these entries. Editing them is
      the whole point.

  <cluster>-VPC-IP_V4 / -IP_V6       max 5
      Built from the VPC's CIDR blocks at synth and then reconciled by nothing.
      It backs the "allow all traffic from VPC" rules. Because EDH does not do
      CloudFormation stack updates, a secondary CIDR added to the VPC after
      install can be reflected here ONLY by editing this list. So it is a
      legitimate write target, and before this command the console was the only
      way to do it.

  any list carrying edh:ManagedBy      reconciled by that subsystem
      Writes are REFUSED and the owner is named. The cross-region overlay's
      peer-endpoint list is the live example: its daemon rewrites it every sync
      cycle against the active peer set, stages removals in a state file under
      /var/lib/edh-overlay, and runs a destructive-change ceiling that refuses a
      whole cycle when too much changes at once. An operator edit there survives
      at most one cycle, and at worst trips the ceiling and pages somebody.

      The tag is the test rather than a list of names, so a subsystem added
      later is covered by tagging its own list and changing nothing here. The
      key follows the convention dcv_alb_manager.py set, whose comment tells the
      next feature to pick its own edh:ManagedBy value instead of reusing one.

VOCABULARY. The resource's own, not a second dialect. A list is identified by
PrefixListName or PrefixListId. An entry is exactly two fields, Cidr and
Description, and --description sets that field rather than contributing a
fragment of one this command composes. Address family is reported as the API
spells it, IPv4 and IPv6. JSON keys are those names in snake_case, which is what
every other edhctl command emits. The verbs are edhctl's -- list, show, add,
remove, as in config, cache, nodes and hardware-profile -- because the house
owns the verbs even where the resource owns the nouns.

CAPACITY IS NOT THE ENTRY COUNT. A security group rule referencing a prefix list
charges that list's MaxEntries against the group's rule quota, once per
reference, against a default of 60. The installer sets 16 on the clients list for
that reason. Measured on a 26.11.0 cluster with high_scale on, the clients list
is referenced 6 times across 4 groups, so one entry of extra headroom costs 6
rules. The command reports headroom and refuses when a list is full. It does not
raise MaxEntries, which is mechanically possible -- the overlay daemon
auto-resizes its own list -- but is a quota judgement for the administrator.

CONCURRENCY. ModifyManagedPrefixList takes the version the caller read and fails
if it moved. Two administrators at once is a real case, so the version travels
from the read to the write and a mismatch is reported as a concurrent edit.

WHAT THIS DOES NOT DO. Create or delete lists, raise MaxEntries, touch security
groups, or offer anything to a non-administrator. In classic CIDR mode there are
no lists at all -- the CIDRs are literal security group rules CloudFormation
owns, with no supported in-place edit -- and the command says so and stops.

IAM. ec2:DescribeManagedPrefixLists on "*", because Describe takes no
resource-level permission, plus ec2:GetManagedPrefixListEntries and
ec2:ModifyManagedPrefixList on prefix-list/* conditioned on
aws:ResourceTag/edh:ClusterId. Confirmed with simulate-custom-policy: this
cluster's tag allowed, a sibling cluster's tag and an untagged list both
implicitDeny. A cluster installed before that grant shipped does not have it, and
EC2 answers UnauthorizedOperation rather than an empty result, so a denial is
reported as a missing grant with the action named.
"""

import ipaddress
import logging
import time

import click
from botocore.exceptions import ClientError

from commands.common import confirm, get_cluster_id, print_output
from utils.aws import boto3_wrapper as utils_boto3
from utils.cast import SocaCastEngine
from utils.error import SocaError
from utils.response import SocaResponse
from utils.validators import Validators

logger = logging.getLogger("soca_logger")

# Put on every resource CloudFormation creates for a cluster by the app-level
# tagging aspect. Verified present on the live clients and VPC lists. The only
# thing that makes a list visible here, and a name is not a substitute: nothing
# stops an operator creating a list called "<cluster>-Clients-IP_V4" by hand.
_CLUSTER_TAG = "edh:ClusterId"

# Declares that a subsystem reconciles this list's entries, which makes an
# operator write a mistake rather than a repair. Same key dcv_alb_manager.py
# uses for ALB listener rules.
_MANAGED_BY_TAG = "edh:ManagedBy"

# The installer's own entry description formats, from cdk_construct.py:
#   clients: f"Client {_af} CIDR - {_cidr}"     (singular "Client")
#   vpc:     f"VPC {_af} CIDR - {_vpc_cidr}"
# Used only to default --description, so an entry added here is
# indistinguishable in the console from one the installer wrote. A role this map
# does not know falls back to the role name as it appears in the list name.
_DESCRIPTION_ROLE = {"clients": "Client", "vpc": "VPC"}

_SETTLED_STATES = ("create-complete", "modify-complete", "restore-complete")
_FAILED_STATES = (
    "create-failed",
    "modify-failed",
    "restore-failed",
    "delete-failed",
)

# A modify on a small list settles in a second or two. This is a ceiling.
_SETTLE_TIMEOUT_SECONDS = 60
_SETTLE_POLL_SECONDS = 2

# The API rejects a description longer than this and loses the whole call.
_DESCRIPTION_MAX = 255

# A default route on the clients list opens the web UI, webshell, DCV and the
# login node SSH port to the internet at once. A legitimate decision, and a
# terrible accident, so it needs --force.
_OPEN_TO_WORLD = ("0.0.0.0/0", "::/0")


@click.group(name="prefix-lists")
def prefix_lists():
    """Read and edit the managed prefix lists this cluster owns."""
    pass


def build_client() -> SocaResponse:
    """An EC2 client, or why one could not be built."""
    _response = utils_boto3.get_boto(service_name="ec2")
    if _response.get("success") is False:
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=f"Unable to create an ec2 client: {_response.get('message')}",
        )
    return SocaResponse(success=True, message=_response.get("message"))


def _build_client(output: str = "text"):
    """Return an EC2 client, exiting with a readable message if it cannot be built.

    output is threaded through so a command asked for as JSON fails as JSON too.
    print_output writes to stdout, so an error path pinned to text drops prose
    into the stream the caller is parsing.
    """
    _response = build_client()
    if not _response.success:
        print_output(message=_response.message, output=output, error=True)
        return None
    return _response.message


def _denial_advice(err: ClientError, actions: str) -> str:
    """Turn an EC2 error into a sentence that says who has to act.

    A cluster installed before the controller grant shipped is the expected
    cause of UnauthorizedOperation, and the remedy is an IAM change rather than
    anything about the list, so the action is named. Any other code passes
    through: reporting a throttle or a service fault as a permissions gap sends
    the operator to repair IAM that is not broken.
    """
    _error = err.response.get("Error", {})
    _code = _error.get("Code", "") or ""
    if _code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
        return (
            "The controller role is not authorized for this call. A cluster "
            f"installed before this feature shipped needs {actions} added to "
            "its controller networking policy, on prefix-list resources "
            f"conditioned on {_CLUSTER_TAG} for this cluster."
        )
    return f"{_code}: {_error.get('Message', '') or err}"


def _tag_value(tags: list, key: str) -> str:
    for _tag in tags or []:
        if _tag.get("Key") == key:
            return _tag.get("Value", "") or ""
    return ""


def _short_name(prefix_list_name: str, cluster_id: str) -> str:
    """The list name with this cluster's prefix removed.

    "<cluster>-Clients-IP_V4" becomes "Clients-IP_V4". The command is already
    scoped to one cluster, so repeating the cluster id in every selector and
    every row of output is noise. The full name still works as a selector.
    """
    _prefix = f"{cluster_id}-"
    if prefix_list_name.startswith(_prefix):
        return prefix_list_name[len(_prefix) :]
    return prefix_list_name


def _role_of(prefix_list_name: str, cluster_id: str) -> str:
    """The role component of the name, lowercased. "Clients-IP_V4" -> "clients".

    Used only to pick a default description format. A name that does not split
    the way the installer writes them yields the whole short name, which is
    still a usable description prefix and never an error.
    """
    _short = _short_name(prefix_list_name=prefix_list_name, cluster_id=cluster_id)
    return _short.rsplit("-", 1)[0].lower() if "-" in _short else _short.lower()


def _af_suffix(prefix_list_name: str, address_family: str) -> str:
    """The address-family token as it appears in the list name: IP_V4 / IP_V6.

    Read off the name when it carries one so a hand-made list keeps its own
    spelling, and derived from the API's AddressFamily otherwise. This exists
    because the name says IP_V4 while the API says IPv4, and the entry
    descriptions the installer wrote use the name's spelling.
    """
    _tail = prefix_list_name.rsplit("-", 1)[-1]
    if _tail.upper() in ("IP_V4", "IP_V6"):
        return _tail.upper()
    return "IP_V6" if address_family == "IPv6" else "IP_V4"


def _cluster_security_groups(ec2_client, cluster_id: str) -> list:
    """This cluster's security groups, fetched once.

    Both the discovery axis and the reference count read the same groups, and
    they have to agree about what a reference is. Fetching here once also stops
    `list` paying a DescribeSecurityGroups per prefix list.

    No ip-permission filter: a group referencing a list only on EGRESS is not
    returned by `ip-permission.prefix-list-id`, which is ingress-only, so
    filtering there would hide exactly the case the egress walk exists for.

    Returns None when the read failed, and a list (possibly empty) when it
    worked. Those are different facts: a cluster with no group referencing a
    list should report a count of zero, while a denied read must report unknown.
    Collapsing both to an empty list made the count claim zero references on a
    cluster whose groups could not be read at all.
    """
    _collected = []
    _token = None
    try:
        while True:
            _kwargs = {
                "Filters": [{"Name": f"tag:{_CLUSTER_TAG}", "Values": [cluster_id]}]
            }
            if _token:
                _kwargs["NextToken"] = _token
            _response = ec2_client.describe_security_groups(**_kwargs)
            _collected.extend(_response.get("SecurityGroups", []))
            _token = _response.get("NextToken")
            if not _token:
                break
    except ClientError as _err:
        logger.debug("Could not read this cluster's security groups: %s", _err)
        return None
    return _collected


def _referenced_ids(security_groups: list) -> set:
    """Prefix list ids any rule in this cluster's security groups points at.

    The second discovery axis, and the one a tag cannot give. An external
    --prefix-list-id is a second, independent ingress grant: it is a peer in
    the ALB, NLB, login-node and DCV rules exactly like the clients list, it
    never receives EDH's tags because EDH did not create it, and it is NEVER
    written to the config store -- it is an installer variable that becomes a
    CDK peer and nothing else. So the rules are the only place it can be found
    after install.

    install_soca.py puts the standard plainly for its own install summary: a
    table that claims to show everything with ingress while silently omitting
    an attached prefix list is worse than no table. Same data, same standard.

    Egress is read as well as ingress. Nothing in a 26.11.0 cluster references
    a list on egress today (measured: 16 ingress references, 0 egress), but the
    rule quota charges both, so counting one would understate capacity the
    moment something does.

    Groups come from _cluster_security_groups, so this axis and the reference
    count below read the same data and cannot disagree.
    """
    _ids = set()
    for _group in security_groups:
        for _key in ("IpPermissions", "IpPermissionsEgress"):
            for _permission in _group.get(_key, []):
                for _listed in _permission.get("PrefixListIds", []):
                    _id = _listed.get("PrefixListId")
                    if _id:
                        _ids.add(_id)
    return _ids


def _describe_by_id(ec2_client, prefix_list_ids: list) -> list:
    """Metadata for specific lists, including ones this account does not own.

    DescribeManagedPrefixLists takes no resource-level permission, so this
    reaches a shared cross-account list and an AWS-managed one as well as our
    own. Ids are requested one at a time: a single unreadable or deleted id in
    a batch would lose the whole call, and a referenced-but-gone list is
    exactly the sort of thing worth seeing.
    """
    _found = []
    for _id in prefix_list_ids:
        try:
            _response = ec2_client.describe_managed_prefix_lists(
                PrefixListIds=[_id]
            )
            _found.extend(_response.get("PrefixLists", []))
        except ClientError as _err:
            logger.debug("Could not describe %s: %s", _id, _err)
            _found.append(
                {
                    "PrefixListId": _id,
                    "PrefixListName": _id,
                    "AddressFamily": "unknown",
                    "State": "unreadable",
                    "MaxEntries": 0,
                    "Tags": [],
                    "_unreadable": True,
                }
            )
    return _found


def discover(ec2_client, cluster_id: str,
             security_groups: list = None) -> SocaResponse:
    """Every prefix list this cluster owns OR points a rule at.

    Two axes, because either alone has a blind spot. The tag finds what EDH
    created, including anything a future feature creates, since the app-level
    tagging aspect tags every stack resource -- verified on the clients, VPC
    and overlay lists of a live cluster. The rules find what actually gates the
    cluster, including a list EDH did not create and a list some later
    subsystem makes at runtime without tagging it.

    The tag lookup is a server-side filter, so another cluster's list is never
    returned by that axis at all.

    An empty success is not an error. It is the normal state in classic CIDR
    mode, and the caller decides what to say about it. A failure means the tag
    describe failed and the result is not an inventory.
    """
    _tagged = []
    _token = None
    try:
        while True:
            _kwargs = {
                "Filters": [{"Name": f"tag:{_CLUSTER_TAG}", "Values": [cluster_id]}]
            }
            if _token:
                _kwargs["NextToken"] = _token
            _response = ec2_client.describe_managed_prefix_lists(**_kwargs)
            _tagged.extend(_response.get("PrefixLists", []))
            _token = _response.get("NextToken")
            if not _token:
                break
    except ClientError as _err:
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=_denial_advice(
                err=_err, actions="ec2:DescribeManagedPrefixLists"
            ),
        )

    _have = {_pl.get("PrefixListId") for _pl in _tagged}
    _groups = security_groups
    if _groups is None:
        _groups = _cluster_security_groups(
            ec2_client=ec2_client, cluster_id=cluster_id
        )
    _extra = sorted(_referenced_ids(security_groups=_groups or []) - _have)
    _all = _tagged + _describe_by_id(ec2_client=ec2_client, prefix_list_ids=_extra)

    return SocaResponse(
        success=True,
        message=sorted(_all, key=lambda _pl: _pl.get("PrefixListName", "")),
    )


def _discover(ec2_client, cluster_id: str, output: str,
              security_groups: list = None) -> list:
    """discover(), printing and exiting when the inventory read failed."""
    _response = discover(
        ec2_client=ec2_client,
        cluster_id=cluster_id,
        security_groups=security_groups,
    )
    if not _response.success:
        print_output(message=_response.message, output=output, error=True)
        return []
    return _response.message


def _resolve(lists: list, selector: str, cluster_id: str):
    """Find one list from a selector, or None.

    Accepted, in order: a pl- id, the full PrefixListName, and the name with
    this cluster's prefix dropped. All case-insensitive except the id, because
    an operator reading "Clients-IP_V4" out of the list output should not have
    to reproduce its capitalization.

    Only the list's own identifiers are accepted. No coined aliases: a second
    name for a thing that already has two is a dialect to learn and keep in
    step.
    """
    _wanted = (selector or "").strip()
    if not _wanted:
        return None

    if _wanted.startswith("pl-"):
        for _pl in lists:
            if _pl.get("PrefixListId") == _wanted:
                return _pl
        return None

    _folded = _wanted.casefold()
    for _pl in lists:
        _name = _pl.get("PrefixListName", "")
        _short = _short_name(prefix_list_name=_name, cluster_id=cluster_id)
        if _folded in (_name.casefold(), _short.casefold()):
            return _pl
    return None


def _entries(ec2_client, prefix_list_id: str) -> tuple:
    """Every entry in a list, paginated. Returns (entries, read_succeeded).

    Paginated even at a ceiling of 16: MaxEntries is a per-list setting an
    administrator can raise, and the overlay daemon raises its own to 1000, so a
    single-page read would start truncating silently on exactly the list that
    grew.

    The caller is told whether the read worked, because an empty list and a
    failed read are different facts and reporting the second as "0 entries"
    would be a false claim about who can reach the cluster.
    """
    _collected = []
    _token = None
    try:
        while True:
            _kwargs = {"PrefixListId": prefix_list_id, "MaxResults": 100}
            if _token:
                _kwargs["NextToken"] = _token
            _response = ec2_client.get_managed_prefix_list_entries(**_kwargs)
            _collected.extend(_response.get("Entries", []))
            _token = _response.get("NextToken")
            if not _token:
                break
    except ClientError as _err:
        # Degrade like the sibling discovery helpers rather than exiting.
        # print_output(error=True) calls sys.exit, and this is called for EVERY
        # list in `list`, so one throttled read aborted the whole listing. It
        # also made adopt's tag-propagation message unreachable: after
        # create_tags the list is tagged, so _row asks for entries, and a
        # not-yet-propagated denial exited before that message could print.
        logger.debug("Could not read entries of %s: %s", prefix_list_id, _err)
        return [], False
    return _collected, True


def _referencing_rules(security_groups: list, prefix_list_id: str) -> tuple:
    """Count the rules pointing at a list. Returns (rules, group names).

    The multiplier on the capacity cost: one extra entry of headroom costs one
    rule per REFERENCE, not per group.

    Counts ingress AND egress, matching _referenced_ids. Counting ingress alone
    reported 0 for a list referenced only on egress -- a list discovery had
    just found by walking egress -- which understated the RULES column and made
    the capacity message say "ingress" for a cost that is not.

    Reads DescribeSecurityGroups output rather than DescribeSecurityGroupRules:
    the controller role holds the former and not the latter, and this has to be
    useful on clusters installed before it existed, where a brand new read
    action is exactly what will be missing.

    None means the groups could not be read, which yields an unknown count
    rather than zero: a false zero reads as "nothing references this", and that
    is the opposite of the truth when the read was denied. An empty list means
    the read worked and found nothing, which really is zero.
    """
    if security_groups is None:
        return -1, []

    _rules = 0
    _groups = []
    for _group in security_groups:
        _hit = False
        for _key in ("IpPermissions", "IpPermissionsEgress"):
            for _permission in _group.get(_key, []):
                for _listed in _permission.get("PrefixListIds", []):
                    if _listed.get("PrefixListId") == prefix_list_id:
                        _rules += 1
                        _hit = True
        if _hit:
            _groups.append(_group.get("GroupName", ""))
    return _rules, _groups


def parse_cidr(value: str) -> SocaResponse:
    """Validate a CIDR. On success the message is {"cidr", "address_family"}.

    strict=True, so a network address with host bits set is rejected rather
    than silently widened. 203.0.113.4/24 is almost always a typo for /32, and
    taking it as 203.0.113.0/24 would admit 254 addresses nobody asked for. The
    message names both readings because the operator cannot tell from a bare
    "invalid" which one was meant.

    A bare address with no prefix length is rejected too. ipaddress would read
    203.0.113.4 as a /32 happily, but the installer requires an explicit mask on
    --client-ip and this is the same data.
    """
    if "/" not in value:
        return SocaResponse(
            success=False,
            message=f"{value} has no prefix length. Give an explicit mask, for "
            f"example {value}/32 for a single IPv4 address."
        )

    try:
        _network = ipaddress.ip_network(value, strict=True)
    except ValueError as _err:
        _hint = ""
        try:
            _loose = ipaddress.ip_network(value, strict=False)
            _host = value.split("/")[0]
            _hint = (
                f" Did you mean {_host}/{_loose.max_prefixlen} for that one "
                f"address, or {_loose} for the whole range?"
            )
        except ValueError:
            pass
        return SocaResponse(
            success=False,
            message=f"{value} is not a valid CIDR: {_err}.{_hint}"
        )

    _cast = SocaCastEngine(data=_network).cast_as(expected_type=str)
    if not _cast.get("success"):
        return SocaError.CAST_ERROR(
            helper=f"Could not render {value} back as text: "
            f"{_cast.get('message')}"
        )

    return SocaResponse(
        success=True,
        message={
            "cidr": _cast.get("message"),
            "address_family": "IPv6" if _network.version == 6 else "IPv4",
        },
    )


def _parse_cidr(value: str, output: str):
    """parse_cidr(), printing and exiting on a CIDR that will not do."""
    _response = parse_cidr(value=value)
    if not _response.success:
        print_output(message=_response.message, output=output, error=True)
        return None, None
    return (
        _response.message.get("cidr"),
        _response.message.get("address_family"),
    )


def _sort_key(entry: dict):
    """Order entries by address so a listing is stable between runs.

    EC2 returns entries unordered -- a live drive got 198.51.100.8/32 back ahead
    of 203.0.113.0/24 -- so without this the rows move and two listings of an
    unchanged list do not compare. Falls back to the raw string for anything
    unparseable, because sorting is presentation and must never end a command.
    """
    _cidr = entry.get("Cidr", "") or ""
    try:
        _network = ipaddress.ip_network(_cidr, strict=False)
        return (0, _network.version, _network.network_address, _network.prefixlen)
    except ValueError:
        return (1, 0, _cidr, 0)


def _classic_mode_message(cluster_id: str) -> str:
    return (
        f"No prefix lists tagged {_CLUSTER_TAG}={cluster_id}. This cluster "
        "uses classic CIDR mode, where the client CIDRs are security group "
        "rules owned by CloudFormation and not editable here."
    )


def _origin(prefix_list: dict, cluster_id: str) -> str:
    """Which of the three kinds of list this is, and the whole write policy.

      cluster    tagged for this cluster, no edh:ManagedBy. The operator's.
      subsystem  tagged for this cluster plus edh:ManagedBy. Its owner's.
      external   reached only through a rule reference. Not EDH's to write.

    An adopted external list reports as cluster, which is the point of
    adopting: once it carries the tag it is managed exactly like any other list
    of this cluster. That is sound because adoption cannot cross an ownership
    boundary -- only the owning account can write tags, so an adopted list was
    already in this account and was named by a human at install.
    """
    if _tag_value(tags=prefix_list.get("Tags", []), key=_CLUSTER_TAG) != cluster_id:
        return "external"
    if _tag_value(tags=prefix_list.get("Tags", []), key=_MANAGED_BY_TAG):
        return "subsystem"
    return "cluster"


def _owner_account(prefix_list: dict) -> str:
    """The account that owns the list, as the API reports it.

    Reads "AWS" for an AWS-managed list and an account id otherwise -- both
    verified live. Worth a column because it decides what is even possible: a
    list owned elsewhere cannot be adopted at all, since tags are written by
    the owning account, so an unreadable-entries row stops being a puzzle and
    becomes a diagnosis.
    """
    return prefix_list.get("OwnerId") or "unknown"


def _self_account(prefix_lists: list, cluster_id: str) -> str:
    """This cluster's own account id, read from a list this cluster OWNS.

    Every list EDH created carries a PrefixListArn whose fifth field is the
    account, so the id comes free from a Describe already made. The
    alternatives both cost more for no benefit: sts:GetCallerIdentity is
    another call and another grant to depend on, and the config store does not
    hold the account id in a key this command otherwise reads.

    THE TAG CHECK IS LOAD BEARING, and leaving it out was a real defect rather
    than a tidiness miss. Callers pass the whole _discover() result, which
    includes rule-referenced external lists, and _discover sorts by
    PrefixListName. So an external list whose name sorts ahead of this
    cluster's own ("customer-corp-egress" < "<cluster>-...") is reached first,
    and if that list is a shared cross-account one this function returned a
    FOREIGN account id -- which then inverts owned_by_this_account for every
    row, and flips the adopt decision from "another account owns this, give up"
    to "this account owns it, go ahead".

    A live run really did put an external list first; it passed only because
    that list happened to sit in the same account. Restricting the scan to
    lists carrying this cluster's tag removes the coincidence.

    Empty when nothing owned was found, which is classic CIDR mode. Callers
    treat an unknown self account as "cannot tell whether an external list is
    local" and say so rather than guessing.
    """
    for _pl in prefix_lists:
        if _tag_value(tags=_pl.get("Tags", []), key=_CLUSTER_TAG) != cluster_id:
            continue
        _arn = _pl.get("PrefixListArn") or ""
        _parts = _arn.split(":")
        if Validators.is_list_length_greater_than(value=_parts, number=4) and _parts[4]:
            return _parts[4]
    return ""


def _row(ec2_client, prefix_list: dict, cluster_id: str, output: str,
         self_account: str = "", security_groups: list = None,
         with_entries: bool = True) -> dict:
    """One list as a dict, using the API's own field names in snake_case."""
    _id = prefix_list.get("PrefixListId")
    _name = prefix_list.get("PrefixListName", "")
    _max = prefix_list.get("MaxEntries", 0)
    _refs, _groups = _referencing_rules(
        security_groups=security_groups, prefix_list_id=_id
    )
    _managed_by = _tag_value(tags=prefix_list.get("Tags", []), key=_MANAGED_BY_TAG)
    _kind = _origin(prefix_list=prefix_list, cluster_id=cluster_id)
    _claimed_by = _tag_value(tags=prefix_list.get("Tags", []), key=_CLUSTER_TAG)

    _record = {
        "prefix_list_name": _name,
        "prefix_list_id": _id,
        "short_name": _short_name(prefix_list_name=_name, cluster_id=cluster_id),
        "address_family": prefix_list.get("AddressFamily"),
        "state": prefix_list.get("State"),
        "version": prefix_list.get("Version"),
        "max_entries": _max,
        "owner_account": _owner_account(prefix_list=prefix_list),
        "owned_by_this_account": (
            _owner_account(prefix_list=prefix_list) == self_account
            if self_account
            else None
        ),
        "origin": _kind,
        "managed_by": _managed_by or None,
        "claimed_by_cluster": _claimed_by or None,
        "operator_editable": _kind == "cluster",
        "referencing_rules": None if _refs < 0 else _refs,
        "referencing_security_groups": _groups,
    }

    # Entries of an external list are out of reach: the Get grant is
    # conditioned on this cluster's tag, which is precisely what an external
    # list lacks. Saying why, with the remedy, beats an empty entry list that
    # reads as "this list is empty".
    if _kind == "external":
        _record["entries_readable"] = False
        _record["entries_unreadable_reason"] = _unreadable_reason(record=_record)
        _record["entry_count"] = None
        _record["free_entries"] = None
        _record["entries"] = []
        return _record

    _record["entries_readable"] = True
    if with_entries:
        _rows, _ok = _entries(ec2_client=ec2_client, prefix_list_id=_id)
        if not _ok:
            _record["entries_readable"] = False
            _record["entries_unreadable_reason"] = (
                "Read failed. If the list was just adopted the tag may "
                "not be visible to IAM yet. Re-run."
            )
            _record["entry_count"] = None
            _record["free_entries"] = None
            _record["entries"] = []
            return _record
        _record["entry_count"] = len(_rows)
        _record["free_entries"] = max(0, _max - len(_rows))
        _record["entries"] = [
            {
                "cidr": _entry.get("Cidr"),
                "description": _entry.get("Description", ""),
            }
            for _entry in sorted(_rows, key=_sort_key)
        ]
    return _record


def _as_text(value, fallback: str = "-") -> str:
    """One cell as text, or the fallback when there is no value to print."""
    if value is None or value == "":
        return fallback
    _cast = SocaCastEngine(data=value).cast_as(expected_type=str)
    return _cast.get("message") if _cast.get("success") else fallback


def _table(headers: list, rows: list, aligns: list, indent: str = "  ") -> list:
    """Render aligned columns, every width taken from the widest cell."""
    _widths = [
        max([len(headers[_i])] + [len(_row[_i]) for _row in rows])
        for _i in range(len(headers))
    ]
    _lines = []
    for _row in [headers] + rows:
        _cells = [
            _row[_i].rjust(_widths[_i])
            if aligns[_i] == "r"
            else _row[_i].ljust(_widths[_i])
            for _i in range(len(headers))
        ]
        _lines.append((indent + "  ".join(_cells)).rstrip())
    return _lines


def _render_list(cluster_id: str, records: list) -> str:
    _rows = []
    for _record in records:
        _entries_cell = "-"
        if _record["entry_count"] is not None:
            _entries_cell = (
                f"{_as_text(value=_record['entry_count'])}/"
                f"{_as_text(value=_record['max_entries'])}"
            )
        _rows.append(
            [
                _record["short_name"],
                _record["prefix_list_id"],
                _as_text(value=_record["address_family"]),
                _entries_cell,
                _as_text(value=_record["referencing_rules"], fallback="?"),
                _as_text(value=_record["owner_account"]),
                _record["managed_by"]
                or ("operator" if _record["origin"] == "cluster" else "-"),
            ]
        )
    return "\n".join(
        [f"Prefix lists reachable from {cluster_id}", ""]
        + _table(
            headers=["NAME", "ID", "FAMILY", "ENTRIES", "RULES", "ACCOUNT", "OWNER"],
            rows=_rows,
            aligns=["l", "l", "l", "r", "r", "l", "l"],
        )
    )


def _render_show(record: dict) -> str:
    _entries_cell = "-"
    _free_cell = "-"
    if record["entries_readable"]:
        _entries_cell = (
            f"{_as_text(value=record['entry_count'])}/"
            f"{_as_text(value=record['max_entries'])}"
        )
        _free_cell = _as_text(value=record["free_entries"])

    _facts = [
        ["Name", record["prefix_list_name"]],
        ["Id", record["prefix_list_id"]],
        ["Family", _as_text(value=record["address_family"])],
        ["State", _as_text(value=record["state"])],
        ["Version", _as_text(value=record["version"])],
        ["Entries", _entries_cell],
        ["Free", _free_cell],
        ["Rules", _as_text(value=record["referencing_rules"], fallback="?")],
        ["Account", _as_text(value=record["owner_account"])],
        ["Origin", _as_text(value=record["origin"])],
        ["Owner", record["managed_by"] or ("operator"
                                           if record["operator_editable"]
                                           else "-")],
        ["Editable", "yes" if record["operator_editable"] else "no"],
    ]
    _width = max(len(_row[0]) for _row in _facts)
    _lines = [f"{_row[0].ljust(_width)}  {_row[1]}" for _row in _facts]

    if record["referencing_security_groups"]:
        _lines.append("")
        _lines.append("Referenced by")
        for _group in record["referencing_security_groups"]:
            _lines.append(f"  {_group}")

    _lines.append("")
    if not record["entries_readable"]:
        _lines.append(f"Entries unreadable: {record['entries_unreadable_reason']}")
        return "\n".join(_lines)
    if not record["entries"]:
        _lines.append("No entries")
        return "\n".join(_lines)
    _lines.append("Entries")
    _lines.extend(
        _table(
            headers=["CIDR", "DESCRIPTION"],
            rows=[
                [_as_text(value=_entry["cidr"]), _entry["description"] or "-"]
                for _entry in record["entries"]
            ],
            aligns=["l", "l"],
        )
    )
    return "\n".join(_lines)


def _require_list(ec2_client, selector: str, cluster_id: str, output: str,
                  lists: list = None, security_groups: list = None):
    """Resolve a selector to one list or end the command with a usable error.

    `lists` lets a caller that already discovered reuse the result instead of
    paying a second round of Describe calls.
    """
    _lists = lists
    if _lists is None:
        _lists = _discover(
            ec2_client=ec2_client,
            cluster_id=cluster_id,
            output=output,
            security_groups=security_groups,
        )
    _found = _resolve(lists=_lists, selector=selector, cluster_id=cluster_id)
    if _found:
        return _found

    # An id neither tagged for this cluster nor referenced by one of its rules
    # is still worth reading. "Is pl-abc the list I think it is" is a real
    # question mid-incident, and it is the only way to ask about a list that
    # has not been wired into a rule yet -- including one in another account,
    # where the answer is that adopting it is impossible. Describe takes no
    # resource-level permission, so this needs nothing new, and the row comes
    # back classified external, so every write path still refuses it.
    #
    # Tried BEFORE the classic-mode message, not after. Behind that guard it was
    # unreachable on exactly the cluster that has no lists to discover, so a
    # bare id there answered "classic CIDR mode" instead of reading the id.
    if (selector or "").startswith("pl-"):
        _direct = _describe_by_id(ec2_client=ec2_client, prefix_list_ids=[selector])
        if _direct and not _direct[0].get("_unreadable"):
            logger.debug(
                "%s is neither tagged for %s nor referenced by its security "
                "groups; reporting it as external",
                selector,
                cluster_id,
            )
            return _direct[0]

    if not _lists:
        print_output(
            message=_classic_mode_message(cluster_id=cluster_id),
            output=output,
            error=True,
        )
        return None

    _names = ", ".join(
        _short_name(
            prefix_list_name=_pl.get("PrefixListName", ""), cluster_id=cluster_id
        )
        for _pl in _lists
    )
    print_output(
        message=(
            f"No prefix list reachable from this cluster matches '{selector}', "
            "and it is not an id that could be read directly. Reachable from "
            f"{cluster_id}: {_names}. A selector is a PrefixListName, that "
            "name without the cluster prefix, or a pl- id."
        ),
        output=output,
        error=True,
    )
    return None


def _unreadable_reason(record: dict) -> str:
    """Why an external list's entries cannot be read, and what to do about it."""
    _base = f"Not tagged {_CLUSTER_TAG} for this cluster. "
    if record.get("owner_account") == "AWS":
        return _base + (
            "AWS-managed list: entries are published by AWS and it cannot "
            "be adopted."
        )
    if record.get("owned_by_this_account") is False:
        return _base + (
            f"Owned by account {record.get('owner_account')}. Only the "
            "owning account can tag it, so it cannot be adopted here."
        )
    if record.get("owned_by_this_account") is None:
        return _base + (
            "Ownership could not be determined. Try 'edhctl prefix-lists "
            f"adopt {record.get('prefix_list_id')}'."
        )
    if record.get("claimed_by_cluster"):
        return _base + (
            f"Already claimed by cluster {record.get('claimed_by_cluster')}."
        )
    return _base + (
        f"Run 'edhctl prefix-lists adopt {record.get('prefix_list_id')}' "
        "to manage it here."
    )


def write_refusal(prefix_list: dict, cluster_id: str, self_account: str) -> str:
    """Why this list may not be written, or "" when it may.

    Two refusals, for different reasons, and keeping them apart matters because
    the remedies differ.

    A subsystem-owned list is refused because an edit does not survive: its
    daemon reconciles the entries and reverts anything an operator sets.

    An external list is refused on ownership. EDH points rules at a list it
    does not manage, and the tag-conditioned grant would deny the call anyway,
    so refusing here is both the policy and the honest preview of what IAM
    would do. The remedy is adoption, and the message names it.

    Returns a reason rather than printing, because print_output(error=True)
    exits the process and a full-screen caller cannot survive that.
    """
    _managed_by = _tag_value(tags=prefix_list.get("Tags", []), key=_MANAGED_BY_TAG)
    _kind = _origin(prefix_list=prefix_list, cluster_id=cluster_id)

    if _kind == "subsystem":
        return (
            f"{prefix_list.get('PrefixListName')} is reconciled by "
            f"{_managed_by}. Edits here are reverted on its next sync."
        )

    if _kind == "external":
        _record = {
            "prefix_list_id": prefix_list.get("PrefixListId"),
            "owner_account": _owner_account(prefix_list=prefix_list),
            "owned_by_this_account": (
                _owner_account(prefix_list=prefix_list) == self_account
                if self_account
                else None
            ),
            "claimed_by_cluster": _tag_value(
                tags=prefix_list.get("Tags", []), key=_CLUSTER_TAG
            )
            or None,
        }
        # The old wording claimed "it is reached only because a security group
        # rule points at it", which a live run against an AWS-managed list
        # looked up by id made false: nothing pointed at it. The tag is the
        # whole reason it is not writable, so say that and nothing more.
        return (
            f"{prefix_list.get('PrefixListName')} carries no "
            f"{_CLUSTER_TAG}={cluster_id} tag. "
            + _unreadable_reason(record=_record)
        )

    return ""


# A refusal of operator input is a SocaResponse, not a SocaError: SocaError
# logs at ERROR with a trace and appends a Request ID to the message. A genuine
# AWS or cast failure still uses SocaError.
def _first_refusal(*responses) -> str:
    """The first refusal reason among these checks, or "" when all pass."""
    for _response in responses:
        if not _response.success:
            _cast = SocaCastEngine(data=_response.message).cast_as(
                expected_type=str
            )
            if not _cast.get("success"):
                return "The check failed and its reason could not be read."
            return _cast.get("message").strip()
    return ""


def family_refusal(prefix_list: dict, cidr: str,
                   address_family: str) -> SocaResponse:
    """Whether this CIDR belongs on this list."""
    if prefix_list.get("AddressFamily") == address_family:
        return SocaResponse(success=True, message="")
    return SocaResponse(
        success=False,
        message=f"{cidr} is {address_family} and "
        f"{prefix_list.get('PrefixListName', '')} is "
        f"{prefix_list.get('AddressFamily')}. Pick the list for that "
        "address family."
    )


def open_to_world_refusal(prefix_list_name: str, cidr: str,
                          override: bool) -> SocaResponse:
    """Whether an all-addresses CIDR is permitted.

    override is --allow-any-source on the CLI and an explicit confirmation in
    a full-screen caller.
    """
    if cidr not in _OPEN_TO_WORLD or override:
        return SocaResponse(success=True, message="")
    return SocaResponse(
        success=False,
        message=f"{cidr} on {prefix_list_name} admits the whole internet. Add "
        "--allow-any-source to proceed."
    )


def full_refusal(prefix_list: dict, entries: list,
                 security_groups: list) -> SocaResponse:
    """Whether another entry fits on this list.

    An in-place description edit is not an add and must not be routed here:
    replacing an existing entry's description is accepted at MaxEntries, while
    a new CIDR is refused with PrefixListMaxEntriesExceeded.
    """
    _max = prefix_list.get("MaxEntries", 0)
    if not Validators.is_list_length_greater_equal_than(value=entries, number=_max):
        return SocaResponse(success=True, message="")
    _refs, _groups = _referencing_rules(
        security_groups=security_groups,
        prefix_list_id=prefix_list.get("PrefixListId"),
    )
    _cost = (
        f"{_refs} rules of quota per entry added, spread over "
        f"{len(_groups)} security groups"
        if _refs > 0
        else "one rule of quota for every rule that references it"
    )
    return SocaResponse(
        success=False,
        message=f"{prefix_list.get('PrefixListName', '')} is full: "
        f"{len(entries)} of {_max} entries. Remove an entry, or replace "
        f"several hosts with a supernet. Raising MaxEntries costs {_cost}."
    )


def missing_entry_refusal(prefix_list_name: str, entries: list,
                          cidr: str) -> SocaResponse:
    """Whether the CIDR is on the list and so can be removed."""
    if any(_entry.get("Cidr") == cidr for _entry in entries):
        return SocaResponse(success=True, message="")
    return SocaResponse(
        success=False,
        message=f"{cidr} is not on {prefix_list_name}, so nothing was removed. "
        "On it now: "
        + (
            ", ".join(
                _entry.get("Cidr", "") for _entry in sorted(entries, key=_sort_key)
            )
            or "nothing"
        )
        + "."
    )


def last_entry_refusal(prefix_list_name: str, entries: list, cidr: str,
                       override: bool) -> SocaResponse:
    """Whether emptying the list is permitted."""
    if override or not Validators.is_list_length_equal_of(value=entries, number=1):
        return SocaResponse(success=True, message="")
    return SocaResponse(
        success=False,
        message=f"{cidr} is the only entry on {prefix_list_name}. Removing it "
        "leaves the list admitting nobody. Add --allow-empty to proceed."
    )


def unreadable_entries_refusal(prefix_list_name: str,
                               read_succeeded: bool) -> SocaResponse:
    """Whether the current entries read, so a write may proceed."""
    if read_succeeded:
        return SocaResponse(success=True, message="")
    return SocaResponse(
        success=False,
        message=f"Could not read the current entries of {prefix_list_name}, so "
        "this command will not guess at them. Re-run in a moment."
    )


def default_description(prefix_list: dict, cluster_id: str,
                        cidr: str) -> SocaResponse:
    """The description an entry gets when the operator supplies none."""
    _name = prefix_list.get("PrefixListName", "")
    _role = _role_of(prefix_list_name=_name, cluster_id=cluster_id)
    _label = _DESCRIPTION_ROLE.get(_role, _role)
    _suffix = _af_suffix(
        prefix_list_name=_name, address_family=prefix_list.get("AddressFamily")
    )
    return SocaResponse(
        success=True, message=f"{_label} {_suffix} CIDR - {cidr}"
    )


def _refuse_if_not_writable(prefix_list: dict, cluster_id: str, self_account: str,
                            output: str) -> bool:
    """Print and exit when this list may not be written. True if refused."""
    _reason = write_refusal(
        prefix_list=prefix_list, cluster_id=cluster_id, self_account=self_account
    )
    if not _reason:
        return False
    print_output(message=_reason, output=output, error=True)
    return True


def _settle(ec2_client, prefix_list_id: str):
    """Poll one list until it stops moving. Returns (state, version).

    A modify returns as soon as EC2 accepts it, while the list sits in
    modify-in-progress for a moment. Returning before it settles would have the
    command claim an address is allowed while the rules behind it are not yet
    updated, which gets debugged as a networking fault.

    THIS RUNS AFTER THE WRITE HAS ALREADY BEEN ACCEPTED, which decides how a
    failure here is handled. An earlier version called _discover on every poll,
    and _discover turns any ClientError into print_output(error=True), which
    exits. So one throttled Describe during the settle window would have
    printed a permissions message and exited non-zero, telling the operator the
    add or remove had failed when it had in fact succeeded -- the worst
    possible lie for this command to tell. A poll failure now degrades to the
    last state seen.

    Polling the single list by id also drops the cost: rediscovery re-ran a tag
    Describe, a DescribeSecurityGroups and a per-id Describe every two seconds
    for up to a minute, to learn one list's state and version.
    """
    _deadline = time.monotonic() + _SETTLE_TIMEOUT_SECONDS
    _state = "unknown"
    _version = None
    while time.monotonic() < _deadline:
        try:
            _response = ec2_client.describe_managed_prefix_lists(
                PrefixListIds=[prefix_list_id]
            )
        except ClientError as _err:
            logger.debug(
                "Could not poll %s while it settled: %s", prefix_list_id, _err
            )
            return _state, _version
        _found = next(iter(_response.get("PrefixLists", [])), None)
        if not _found:
            return "unknown", None
        _state = _found.get("State", "unknown")
        _version = _found.get("Version")
        if _state in _SETTLED_STATES or _state in _FAILED_STATES:
            return _state, _version
        time.sleep(_SETTLE_POLL_SECONDS)
    return _state, _version


def _unconfirmed_note(state: str, prefix_list_name: str) -> str:
    """A caveat for a settle that neither confirmed nor failed, else "".

    _settle degrades to its last seen state on a poll failure or a timeout, so
    a non-failed state is not the same as a confirmed one.
    """
    if state in _SETTLED_STATES:
        return ""
    return (
        f"\n  {state}: not confirmed settled. "
        f"Check with prefix-lists show {prefix_list_name}"
    )


def modify(ec2_client, prefix_list: dict, **changes) -> SocaResponse:
    """Apply one change, or why it was refused."""
    try:
        ec2_client.modify_managed_prefix_list(
            PrefixListId=prefix_list.get("PrefixListId"),
            CurrentVersion=prefix_list.get("Version"),
            **changes,
        )
        return SocaResponse(success=True, message="")
    except ClientError as _err:
        _code = _err.response.get("Error", {}).get("Code", "") or ""
        if _code == "IncorrectState":
            return SocaError.AWS_API_ERROR(
                service_name="ec2",
                helper=f"{prefix_list.get('PrefixListName')} is "
                f"{prefix_list.get('State')} and cannot be changed yet. "
                f"Re-run shortly. {_err}",
            )
        # Match the error CODE, not the message text. An earlier version tested
        # `"version" in str(_err).lower()`, which keys off wording AWS can
        # change and would also classify any unrelated error whose message
        # happens to contain "version" as a concurrent edit. The real code was
        # confirmed against EC2 by modifying a disposable list with a stale
        # CurrentVersion: PrefixListVersionMismatch, message "The prefix list
        # has the incorrect version number."
        if _code == "PrefixListVersionMismatch":
            return SocaError.AWS_API_ERROR(
                service_name="ec2",
                helper=f"Version {prefix_list.get('Version')} is no longer "
                f"current, so the list changed under this command. Re-run. "
                f"{_err}",
            )
        return SocaError.AWS_API_ERROR(
            service_name="ec2",
            helper=_denial_advice(
                err=_err, actions="ec2:ModifyManagedPrefixList"
            ),
        )


def _modify(ec2_client, prefix_list: dict, output: str, **changes) -> bool:
    """modify(), printing and exiting on failure. True on OK."""
    _response = modify(
        ec2_client=ec2_client, prefix_list=prefix_list, **changes
    )
    if not _response.success:
        print_output(message=_response.message, output=output, error=True)
        return False
    return True


_OUTPUT_OPTION = click.option(
    "--output",
    default="text",
    type=click.Choice(["text", "json", "yaml"]),
    help="Output format",
)


def _refuse_prompt_in_machine_output(output: str, force: bool) -> bool:
    """Require --force when the caller asked for json or yaml. True if refused.

    confirm() in commands/common.py prompts with input(), which writes the
    prompt to STDOUT -- the same stream a json or yaml consumer parses. A
    caller asking for machine-readable output is not at a terminal, so the
    honest answer is to require the explicit flag.

    --force only skips that confirmation. The two dangerous operations have
    their own flags, so an automated caller is never pushed into disabling a
    guard just to get parseable output.
    """
    if output == "text" or force:
        return False
    print_output(
        message=(
            f"--output {output} needs --force: the confirmation prompt "
            "writes to stdout."
        ),
        output=output,
        error=True,
    )
    return True


@prefix_lists.command(name="list")
@_OUTPUT_OPTION
def list_lists(output):
    """List the managed prefix lists this cluster owns."""
    _cluster_id = get_cluster_id()
    _ec2 = _build_client(output=output)
    _sgs = _cluster_security_groups(ec2_client=_ec2, cluster_id=_cluster_id)
    _lists = _discover(
        ec2_client=_ec2,
        cluster_id=_cluster_id,
        output=output,
        security_groups=_sgs,
    )
    if not _lists:
        print_output(
            message=_classic_mode_message(cluster_id=_cluster_id),
            output=output,
            error=True,
        )
        return

    _account = _self_account(prefix_lists=_lists, cluster_id=_cluster_id)
    _records = [
        _row(
            ec2_client=_ec2,
            prefix_list=_pl,
            cluster_id=_cluster_id,
            output=output,
            self_account=_account,
            security_groups=_sgs,
        )
        for _pl in _lists
    ]
    if output == "text":
        print_output(
            message=_render_list(cluster_id=_cluster_id, records=_records),
            output=output,
        )
    else:
        print_output(
            message={
                "cluster_id": _cluster_id,
                "account_id": _account or None,
                "prefix_lists": _records,
            },
            output=output,
        )


@prefix_lists.command(name="show")
@click.argument("selector")
@_OUTPUT_OPTION
def show_list(selector, output):
    """Show one prefix list and its entries."""
    _cluster_id = get_cluster_id()
    _ec2 = _build_client(output=output)
    _sgs = _cluster_security_groups(ec2_client=_ec2, cluster_id=_cluster_id)
    _lists = _discover(
        ec2_client=_ec2,
        cluster_id=_cluster_id,
        output=output,
        security_groups=_sgs,
    )
    _found = _require_list(
        ec2_client=_ec2,
        selector=selector,
        cluster_id=_cluster_id,
        output=output,
        lists=_lists,
        security_groups=_sgs,
    )
    if not _found:
        return

    _record = _row(
        ec2_client=_ec2,
        prefix_list=_found,
        cluster_id=_cluster_id,
        output=output,
        self_account=_self_account(
            prefix_lists=_lists, cluster_id=_cluster_id
        ),
        security_groups=_sgs,
    )
    if output == "text":
        print_output(message=_render_show(record=_record), output=output)
    else:
        print_output(message=_record, output=output)


@prefix_lists.command(name="adopt")
@click.argument("selector")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Report what would happen and change nothing",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Skip the confirmation",
)
@_OUTPUT_OPTION
def adopt_list(selector, dry_run, force, output):
    """Tag an external prefix list so this cluster can read and edit it."""
    if not dry_run and _refuse_prompt_in_machine_output(
        output=output, force=force
    ):
        return
    _cluster_id = get_cluster_id()
    _ec2 = _build_client(output=output)
    _sgs = _cluster_security_groups(ec2_client=_ec2, cluster_id=_cluster_id)
    _lists = _discover(
        ec2_client=_ec2,
        cluster_id=_cluster_id,
        output=output,
        security_groups=_sgs,
    )
    _found = _require_list(
        ec2_client=_ec2,
        selector=selector,
        cluster_id=_cluster_id,
        output=output,
        lists=_lists,
        security_groups=_sgs,
    )
    if not _found:
        return

    _account = _self_account(prefix_lists=_lists, cluster_id=_cluster_id)
    _name = _found.get("PrefixListName", "")
    _id = _found.get("PrefixListId")
    _kind = _origin(prefix_list=_found, cluster_id=_cluster_id)
    _owner = _owner_account(prefix_list=_found)

    if _kind != "external":
        print_output(
            message=(
                f"{_name} is already tagged {_CLUSTER_TAG}={_cluster_id}, so "
                "there is nothing to adopt."
                + (
                    f" Its entries are reconciled by "
                    f"{_tag_value(tags=_found.get('Tags', []), key=_MANAGED_BY_TAG)}, "
                    "so edits are still refused."
                    if _kind == "subsystem"
                    else ""
                )
            ),
            output=output,
        )
        return

    # Three outcomes, and which one applies is decided by facts rather than by
    # trying the call and reading the error. Only the owning account can write
    # a resource's tags, so a list owned elsewhere is impossible rather than
    # merely unpermitted, and saying so is more useful than an AccessDenied.
    if _owner == "AWS":
        print_output(
            message=(
                f"{_name} is an AWS-managed list and cannot be adopted. "
                "Nothing changed."
            ),
            output=output,
            error=True,
        )
        return

    if _account and _owner != _account:
        print_output(
            message=(
                f"{_name} is owned by account {_owner}, this cluster runs in "
                f"{_account}. Only the owning account can tag it. Nothing "
                "changed."
            ),
            output=output,
            error=True,
        )
        return

    _claimed = _tag_value(tags=_found.get("Tags", []), key=_CLUSTER_TAG)
    if _claimed:
        print_output(
            message=(
                f"{_name} is already claimed by cluster {_claimed}. Nothing "
                "changed."
            ),
            output=output,
            error=True,
        )
        return

    _plan = {
        "action": "adopt",
        "prefix_list_name": _name,
        "prefix_list_id": _id,
        "owner_account": _owner,
        "tag_key": _CLUSTER_TAG,
        "tag_value": _cluster_id,
        "dry_run": bool(dry_run),
    }

    if dry_run:
        _plan["would_apply"] = True
        if output == "text":
            print_output(
                message=(
                    f"Would tag {_name} ({_id}) with "
                    f"{_CLUSTER_TAG}={_cluster_id}. Nothing was changed.\n"
                    "  After that its entries become readable here, and "
                    "'add' and 'remove' work on it like any list of this "
                    "cluster."
                ),
                output=output,
            )
        else:
            print_output(message=_plan, output=output)
        return

    if not force:
        if (
            confirm(
                prompt=(
                    f"Tag {_name} ({_id}) with {_CLUSTER_TAG}={_cluster_id}? "
                    "This cluster will then be able to add and remove its "
                    "entries, and those entries gate access for everything "
                    "referencing it (add --force to skip this confirmation)"
                )
            )
            is False
        ):
            print_output(message="Exiting", output=output, error=True)
            return

    try:
        _ec2.create_tags(
            Resources=[_id],
            Tags=[{"Key": _CLUSTER_TAG, "Value": _cluster_id}],
        )
    except ClientError as _err:
        _code = _err.response.get("Error", {}).get("Code", "") or ""
        if _code in ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException"):
            print_output(
                message=(
                    f"Not authorized to tag {_id}. The grant covers only ids "
                    "given at install with --prefix-list-id. Run this with "
                    "your own credentials:\n\n"
                    f"  aws ec2 create-tags --region <region> --resources {_id} "
                    f"--tags Key={_CLUSTER_TAG},Value={_cluster_id}\n\n"
                    f"then 'edhctl prefix-lists show {_id}'. Nothing changed."
                ),
                output=output,
                error=True,
            )
            return
        print_output(
            message=f"{_code}: {_err.response.get('Error', {}).get('Message', _err)}",
            output=output,
            error=True,
        )
        return

    # Verify by reading the tag back rather than trusting the call. CreateTags
    # answers success before the tag is necessarily visible to a condition
    # evaluation, and the whole value of adopting is that the Get and Modify
    # grants now match, so the useful confirmation is that the entries read.
    _after = _describe_by_id(ec2_client=_ec2, prefix_list_ids=[_id])
    _record = (
        _row(
            ec2_client=_ec2,
            prefix_list=_after[0],
            cluster_id=_cluster_id,
            output=output,
            self_account=_account,
            security_groups=_sgs,
        )
        if _after
        else None
    )
    _plan["applied"] = True
    _plan["origin_now"] = _record.get("origin") if _record else "unknown"
    _plan["entries_readable_now"] = (
        _record.get("entries_readable") if _record else None
    )

    if output == "text":
        _tail = ""
        if _record and _record.get("entries_readable"):
            _tail = (
                f"\n  Entries now readable: {_record.get('entry_count')} of "
                f"{_record.get('max_entries')} used."
            )
        elif _record:
            _tail = (
                "\n  The tag is set but the entries still did not read. IAM "
                "can take a moment to see a new tag; re-run "
                f"'edhctl prefix-lists show {_id}'."
            )
        print_output(
            message=(
                f"Adopted {_name} ({_id}) for {_cluster_id}." + _tail
            ),
            output=output,
        )
    else:
        print_output(message=_plan, output=output)


@prefix_lists.command(name="add")
@click.argument("selector")
@click.argument("cidr")
@click.option(
    "--description",
    default="",
    help="Sets the entry's Description field. Defaults to the installer's format",
)
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Skip the confirmation prompt",
)
@click.option(
    "--allow-any-source",
    is_flag=True,
    default=False,
    help="Permit a default route, which admits the whole internet",
)
@_OUTPUT_OPTION
def add_entry(selector, cidr, description, force, allow_any_source, output):
    """Add a CIDR to a prefix list."""
    if _refuse_prompt_in_machine_output(output=output, force=force):
        return
    _cluster_id = get_cluster_id()
    _cidr, _family = _parse_cidr(value=cidr, output=output)
    if not _cidr:
        return

    _ec2 = _build_client(output=output)
    _sgs = _cluster_security_groups(ec2_client=_ec2, cluster_id=_cluster_id)
    _lists = _discover(
        ec2_client=_ec2,
        cluster_id=_cluster_id,
        output=output,
        security_groups=_sgs,
    )
    _found = _require_list(
        ec2_client=_ec2,
        selector=selector,
        cluster_id=_cluster_id,
        output=output,
        lists=_lists,
        security_groups=_sgs,
    )
    if not _found:
        return
    if _refuse_if_not_writable(
        prefix_list=_found,
        cluster_id=_cluster_id,
        self_account=_self_account(prefix_lists=_lists, cluster_id=_cluster_id),
        output=output,
    ):
        return

    _name = _found.get("PrefixListName", "")
    _refusal = _first_refusal(
        family_refusal(
            prefix_list=_found, cidr=_cidr, address_family=_family
        ),
        open_to_world_refusal(
            prefix_list_name=_name, cidr=_cidr, override=allow_any_source
        ),
    )
    if _refusal:
        print_output(message=_refusal, output=output, error=True)
        return

    _id = _found.get("PrefixListId")
    _max = _found.get("MaxEntries", 0)
    _rows, _rows_ok = _entries(ec2_client=_ec2, prefix_list_id=_id)
    _refusal = _first_refusal(
        unreadable_entries_refusal(
            prefix_list_name=_name, read_succeeded=_rows_ok
        )
    )
    if _refusal:
        print_output(message=_refusal, output=output, error=True)
        return

    for _entry in _rows:
        if _entry.get("Cidr") == _cidr:
            print_output(
                message=(
                    f"{_cidr} is already on {_name} "
                    f"({_entry.get('Description', '') or 'no description'}). "
                    "Nothing to do."
                ),
                output=output,
            )
            return

    _refusal = _first_refusal(
        full_refusal(
            prefix_list=_found, entries=_rows, security_groups=_sgs
        )
    )
    if _refusal:
        print_output(message=_refusal, output=output, error=True)
        return

    if not description:
        description = default_description(
            prefix_list=_found, cluster_id=_cluster_id, cidr=_cidr
        ).message
    description = description[:_DESCRIPTION_MAX]

    if not force:
        if (
            confirm(
                prompt=(
                    f"Add {_cidr} to {_name} (add --force to skip this "
                    "confirmation) ?"
                )
            )
            is False
        ):
            print_output(message="Exiting", output=output, error=True)
            return

    if not _modify(
        ec2_client=_ec2,
        prefix_list=_found,
        output=output,
        AddEntries=[{"Cidr": _cidr, "Description": description}],
    ):
        return

    _state, _version = _settle(ec2_client=_ec2, prefix_list_id=_id)
    if _state in _FAILED_STATES:
        print_output(
            message=(
                f"{_cidr} was accepted but {_name} settled in {_state}."
            ),
            output=output,
            error=True,
        )
        return

    _result = {
        "action": "add",
        "prefix_list_name": _name,
        "prefix_list_id": _id,
        "cidr": _cidr,
        "description": description,
        "address_family": _found.get("AddressFamily"),
        "state": _state,
        "settled": _state in _SETTLED_STATES,
        "version": _version,
        "entry_count": len(_rows) + 1,
        "max_entries": _max,
    }
    if output == "text":
        print_output(
            message=(
                f"Added {_cidr} to {_name}. Now version {_version}, state "
                f"{_state}, {len(_rows) + 1} of {_max} entries used.\n"
                f"  description: {description}"
                + _unconfirmed_note(state=_state, prefix_list_name=_name)
            ),
            output=output,
        )
    else:
        print_output(message=_result, output=output)


@prefix_lists.command(name="remove")
@click.argument("selector")
@click.argument("cidr")
@click.option(
    "--force",
    is_flag=True,
    default=False,
    help="Skip the confirmation prompt",
)
@click.option(
    "--allow-empty",
    is_flag=True,
    default=False,
    help="Permit removing the last entry, which leaves the list admitting nobody",
)
@_OUTPUT_OPTION
def remove_entry(selector, cidr, force, allow_empty, output):
    """Remove a CIDR from a prefix list."""
    if _refuse_prompt_in_machine_output(output=output, force=force):
        return
    _cluster_id = get_cluster_id()
    _cidr, _family = _parse_cidr(value=cidr, output=output)
    if not _cidr:
        return

    _ec2 = _build_client(output=output)
    _sgs = _cluster_security_groups(ec2_client=_ec2, cluster_id=_cluster_id)
    _lists = _discover(
        ec2_client=_ec2,
        cluster_id=_cluster_id,
        output=output,
        security_groups=_sgs,
    )
    _found = _require_list(
        ec2_client=_ec2,
        selector=selector,
        cluster_id=_cluster_id,
        output=output,
        lists=_lists,
        security_groups=_sgs,
    )
    if not _found:
        return
    if _refuse_if_not_writable(
        prefix_list=_found,
        cluster_id=_cluster_id,
        self_account=_self_account(prefix_lists=_lists, cluster_id=_cluster_id),
        output=output,
    ):
        return

    _name = _found.get("PrefixListName", "")
    _id = _found.get("PrefixListId")
    _rows, _rows_ok = _entries(ec2_client=_ec2, prefix_list_id=_id)
    _refusal = _first_refusal(
        unreadable_entries_refusal(
            prefix_list_name=_name, read_succeeded=_rows_ok
        )
    )
    if _refusal:
        print_output(message=_refusal, output=output, error=True)
        return

    _refusal = _first_refusal(
        missing_entry_refusal(
            prefix_list_name=_name, entries=_rows, cidr=_cidr
        ),
        last_entry_refusal(
            prefix_list_name=_name,
            entries=_rows,
            cidr=_cidr,
            override=allow_empty,
        ),
    )
    if _refusal:
        print_output(message=_refusal, output=output, error=True)
        return

    if not force:
        if (
            confirm(
                prompt=(
                    f"Remove {_cidr} from {_name} (add --force to skip this "
                    "confirmation) ?"
                )
            )
            is False
        ):
            print_output(message="Exiting", output=output, error=True)
            return

    if not _modify(
        ec2_client=_ec2,
        prefix_list=_found,
        output=output,
        RemoveEntries=[{"Cidr": _cidr}],
    ):
        return

    _state, _version = _settle(ec2_client=_ec2, prefix_list_id=_id)
    if _state in _FAILED_STATES:
        print_output(
            message=(
                f"{_cidr} was removed but {_name} settled in {_state}."
            ),
            output=output,
            error=True,
        )
        return

    _result = {
        "action": "remove",
        "prefix_list_name": _name,
        "prefix_list_id": _id,
        "cidr": _cidr,
        "address_family": _found.get("AddressFamily"),
        "state": _state,
        "settled": _state in _SETTLED_STATES,
        "version": _version,
        "entry_count": len(_rows) - 1,
        "max_entries": _found.get("MaxEntries", 0),
    }
    if output == "text":
        print_output(
            message=(
                f"Removed {_cidr} from {_name}. Now version {_version}, state "
                f"{_state}, {len(_rows) - 1} of "
                f"{_found.get('MaxEntries', 0)} entries used."
                + _unconfirmed_note(state=_state, prefix_list_name=_name)
            ),
            output=output,
        )
    else:
        print_output(message=_result, output=output)

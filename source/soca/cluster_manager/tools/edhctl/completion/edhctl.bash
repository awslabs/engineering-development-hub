# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# GENERATED FILE -- DO NOT EDIT BY HAND.
# Regenerate with: python3 tests/modules/generate_edhctl_completion.py --write
#
# Bash tab completion for edhctl. It deliberately calls no Python: an edhctl
# invocation reads SSM before it parses argv, so a completion that shelled out
# to edhctl would cost an SSM round trip per Tab press and would stop working
# on a cluster whose config is unreachable. See the generator's docstring.
#
# Registered with 'complete -F' directly rather than by dropping a file into
# /etc/bash_completion.d, so that it needs no bash-completion package.

# Subcommands available at a given command path.
_edhctl_subcommands() {
  case "$1" in
    '') echo 'ad cache cert config crypto db filesystems hardware-profile keys login-nodes logs mirror nodes notifications pcs placement-history prefix-lists schedulers sso support tui usb-profile userprefs' ;;
    'ad') echo 'computers export otp-join users verify' ;;
    'ad computers') echo 'expected-name explore list prune show snapshot spn-conflict' ;;
    'ad otp-join') echo 'clear show' ;;
    'ad users') echo 'list show' ;;
    'ad verify') echo 'bind directory replication' ;;
    'cache') echo 'delete get scan set' ;;
    'cert') echo 'acm-setup list-targets reload renew set show' ;;
    'config') echo 'get history key-exists rollback set snapshot' ;;
    'crypto') echo 'list report resources set show' ;;
    'db') echo 'bloat capacity connections export import locks pitr schema snapshot status table-sizes upgrade vacuum' ;;
    'db pitr') echo 'restore window' ;;
    'db snapshot') echo 'create delete list' ;;
    'filesystems') echo 'apply get set snapshot update' ;;
    'filesystems snapshot') echo 'create delete list' ;;
    'hardware-profile') echo 'bind list resolve show' ;;
    'keys') echo 'report' ;;
    'login-nodes') echo 'rebuild-bootstrap' ;;
    'logs') echo 'alb hpc lambda web-interface' ;;
    'logs alb') echo 'disable download enable fetch list purge retention status' ;;
    'logs hpc') echo 'fetch list' ;;
    'logs lambda') echo 'failed fetch list watch' ;;
    'logs web-interface') echo 'failed fetch watch' ;;
    'mirror') echo 'keys recover status' ;;
    'nodes') echo 'create-alwayson create-external delete-alwayson delete-external list list-alwayson' ;;
    'notifications') echo 'list subscribe test unsubscribe' ;;
    'pcs') echo 'register' ;;
    'placement-history') echo 'az raw summary' ;;
    'prefix-lists') echo 'add adopt list remove show' ;;
    'schedulers') echo 'datastore get resources set update' ;;
    'schedulers datastore') echo 'disable enable set status' ;;
    'sso') echo 'configure disable instructions status verify' ;;
    'support') echo 'ack patch verify' ;;
    'support ack') echo 'add list remove' ;;
    'support patch') echo 'apply list' ;;
    'tui') echo 'ad prefix-lists' ;;
    'usb-profile') echo 'list show' ;;
    'userprefs') echo 'clear list reconcile show' ;;
    *) return 1 ;;
  esac
}

# Every option spelling accepted at a given command path.
_edhctl_options() {
  case "$1" in
    '') echo '--help' ;;
    'ad') echo '--help' ;;
    'ad computers') echo '--help' ;;
    'ad computers expected-name') echo '--help' ;;
    'ad computers explore') echo '--depth --empty --help --no-empty --ou --output' ;;
    'ad computers list') echo '--help --long --name --one-level --orphans-only --ou --output --stale-days' ;;
    'ad computers prune') echo '--apply --help --limit --ou --output --stale-days --yes' ;;
    'ad computers show') echo '--help --ou --output' ;;
    'ad computers snapshot') echo '--all-attrs --detail --help --name --ou --output' ;;
    'ad computers spn-conflict') echo '--gc --help --output --spn' ;;
    'ad export') echo '--help' ;;
    'ad otp-join') echo '--help' ;;
    'ad otp-join clear') echo '--help --yes' ;;
    'ad otp-join show') echo '--help --output' ;;
    'ad users') echo '--help' ;;
    'ad users list') echo '--blocked-only --help --like --name --nss --one-level --ou --output' ;;
    'ad users show') echo '--help --like --ou --output' ;;
    'ad verify') echo '--help' ;;
    'ad verify bind') echo '--allow-plaintext --apply --help --output' ;;
    'ad verify directory') echo '--export --help --ou --output --read-only --write' ;;
    'ad verify replication') echo '--count --export --help --interval --ou --output --timeout' ;;
    'cache') echo '--help' ;;
    'cache delete') echo '--help --key -k' ;;
    'cache get') echo '--help --key --output -k' ;;
    'cache scan') echo '--help --pattern -p' ;;
    'cache set') echo '--expire --help --key --value -e -k -v' ;;
    'cert') echo '--help' ;;
    'cert acm-setup') echo '--help --target' ;;
    'cert list-targets') echo '--help --output' ;;
    'cert reload') echo '--help --target' ;;
    'cert renew') echo '--force --help' ;;
    'cert set') echo '--cert-file --chain-file --from-acm --help --hostname --key-file --now --target' ;;
    'cert show') echo '--help --output --target' ;;
    'config') echo '--help' ;;
    'config get') echo '--help --key --output -k' ;;
    'config history') echo '--help --key --output -k' ;;
    'config key-exists') echo '--help --key -k' ;;
    'config rollback') echo '--force --help --key --version -k -v' ;;
    'config set') echo '--help --key --value -k -v' ;;
    'config snapshot') echo '--help --output -f' ;;
    'crypto') echo '--help' ;;
    'crypto list') echo '--help --output --policies' ;;
    'crypto report') echo '--actionable-only --exit-code --help --include-nodes --output --skip-resources --timeout' ;;
    'crypto resources') echo '--category --help --output --state' ;;
    'crypto set') echo '--dry-run --force --help --now --output --policy --setting --timeout --value -p -s -v' ;;
    'crypto show') echo '--help --output --setting -s' ;;
    'db') echo '--help' ;;
    'db bloat') echo '--help --output --top' ;;
    'db capacity') echo '--help --hours --output' ;;
    'db connections') echo '--help --idle-threshold --output' ;;
    'db export') echo '--dest --exclude --help --output --tables' ;;
    'db import') echo '--allow-region-mismatch --confirm --dry-run --exclude --help --mode --output --src --tables' ;;
    'db locks') echo '--help --output' ;;
    'db pitr') echo '--help' ;;
    'db pitr restore') echo '--confirm --help --latest --name --no-wait --output --restore-type --to --wait' ;;
    'db pitr window') echo '--help --output' ;;
    'db schema') echo '--help --output' ;;
    'db snapshot') echo '--help' ;;
    'db snapshot create') echo '--help --name --no-wait --output --wait' ;;
    'db snapshot delete') echo '--confirm --help --name --output' ;;
    'db snapshot list') echo '--help --output' ;;
    'db status') echo '--help --output' ;;
    'db table-sizes') echo '--help --output --top' ;;
    'db upgrade') echo '--dry-run --help --output --yes' ;;
    'db vacuum') echo '--analyze --dry-run --full --help --no-analyze --output --table' ;;
    'filesystems') echo '--help' ;;
    'filesystems apply') echo '--base-os --dry-run --force --help --instance-ids --node-types --output --timeout' ;;
    'filesystems get') echo '--flatten --help --key --output -k' ;;
    'filesystems set') echo '--cifs-share-name --enabled --filesystem-name --force --help --mount-drive-letter --mount-options --mount-path --mount-target --on-mount-failure --provider -d -e -f -m -n -o -p -t' ;;
    'filesystems snapshot') echo '--help' ;;
    'filesystems snapshot create') echo '--filesystem-name --help --name --no-wait --output --wait -n' ;;
    'filesystems snapshot delete') echo '--filesystem-name --force --help --name --output -n' ;;
    'filesystems snapshot list') echo '--filesystem-name --help --output -n' ;;
    'filesystems update') echo '--filesystem-name --force --help --key --provider --value -k -n -p -v' ;;
    'hardware-profile') echo '--help' ;;
    'hardware-profile bind') echo '--clear --help --profile --project --stack --yes' ;;
    'hardware-profile list') echo '--help --output' ;;
    'hardware-profile resolve') echo '--help --output --project --stack' ;;
    'hardware-profile show') echo '--help --output' ;;
    'keys') echo '--help' ;;
    'keys report') echo '--help --output --reclaimable-only --verbose -v' ;;
    'login-nodes') echo '--help' ;;
    'login-nodes rebuild-bootstrap') echo '--base-os --force --help' ;;
    'logs') echo '--help' ;;
    'logs alb') echo '--help' ;;
    'logs alb disable') echo '--help' ;;
    'logs alb download') echo '--dest --from --help --to' ;;
    'logs alb enable') echo '--help' ;;
    'logs alb fetch') echo '--contains --from --help --limit --to' ;;
    'logs alb list') echo '--from --help --limit --output --to' ;;
    'logs alb purge') echo '--apply --before --help --output --yes' ;;
    'logs alb retention') echo '--days --help' ;;
    'logs alb status') echo '--help --output' ;;
    'logs hpc') echo '--help' ;;
    'logs hpc fetch') echo '--ai-assistant --from --help --job-id --limit --log-file --log-level --node --output --to' ;;
    'logs hpc list') echo '--help --job-id --output' ;;
    'logs lambda') echo '--help' ;;
    'logs lambda failed') echo '--help --lines --timeout' ;;
    'logs lambda fetch') echo '--ai-assistant --from --function-name --help --limit --log-level --output --to' ;;
    'logs lambda list') echo '--help --output --timeout' ;;
    'logs lambda watch') echo '--function-name --help --interval --log-level --sns-topic-arn --sns-topic-trigger-log-level --timeout' ;;
    'logs web-interface') echo '--help' ;;
    'logs web-interface failed') echo '--help --lines' ;;
    'logs web-interface fetch') echo '--ai-assistant --from --help --limit --log-file --log-level --output --to' ;;
    'logs web-interface watch') echo '--help --interval --log-file --log-level --timeout' ;;
    'mirror') echo '--help' ;;
    'mirror keys') echo '--degraded-only --help --output' ;;
    'mirror recover') echo '--dry-run --failure-mode --force --help --key --no-wait --output -k' ;;
    'mirror status') echo '--help --output' ;;
    'nodes') echo '--help' ;;
    'nodes create-alwayson') echo '--anonymous-metrics --base-os --capacity-reservation-id --efa-support --force-ri --fsx-lustre --fsx-lustre-deployment-type --fsx-lustre-per-unit-throughput --fsx-lustre-size --fsx-lustre-storage-type --help --ht-support --instance-ami --instance-profile --instance-type --job-owner --job-queue --keep-ebs --node-label --nodes --placement-group --root-size --scheduler-identifier --scratch-iops --scratch-size --security-groups --spot-allocation-count --spot-allocation-strategy --spot-price --subnet-ids --terminate-when-idle' ;;
    'nodes create-external') echo '--cpu-arch --help --mom --name --node-label --queue --scheduler-identifier' ;;
    'nodes delete-alwayson') echo '--alwayson-stack-identifier --force --help' ;;
    'nodes delete-external') echo '--force --help --name --scheduler-identifier' ;;
    'nodes list') echo '--help --node-lifecycles --node-types --scheduler-identifier --stack-id' ;;
    'nodes list-alwayson') echo '--alwayson-identifier --help' ;;
    'notifications') echo '--help' ;;
    'notifications list') echo '--help --output' ;;
    'notifications subscribe') echo '--email --help --output -e' ;;
    'notifications test') echo '--help --message -m' ;;
    'notifications unsubscribe') echo '--email --force --help --subscription-arn -a -e' ;;
    'pcs') echo '--help' ;;
    'pcs register') echo '--cluster-identifier --enabled --force --help --region' ;;
    'placement-history') echo '--help' ;;
    'placement-history az') echo '--domain --help --output --subject --window-days' ;;
    'placement-history raw') echo '--domain --help --limit --output --subject --window-days' ;;
    'placement-history summary') echo '--domain --help --output --subject --window-days' ;;
    'prefix-lists') echo '--help' ;;
    'prefix-lists add') echo '--allow-any-source --description --force --help --output' ;;
    'prefix-lists adopt') echo '--dry-run --force --help --output' ;;
    'prefix-lists list') echo '--help --output' ;;
    'prefix-lists remove') echo '--allow-empty --force --help --output' ;;
    'prefix-lists show') echo '--help --output' ;;
    'schedulers') echo '--help' ;;
    'schedulers datastore') echo '--help' ;;
    'schedulers datastore disable') echo '--force --help --scheduler-identifier -n' ;;
    'schedulers datastore enable') echo '--force --help --max-acu --min-acu --scheduler-identifier -n' ;;
    'schedulers datastore set') echo '--help --max-acu --min-acu --scheduler-identifier -n' ;;
    'schedulers datastore status') echo '--help --output --scheduler-identifier -n' ;;
    'schedulers get') echo '--flatten --help --output --scheduler-identifier' ;;
    'schedulers resources') echo '--apply --help --output --scheduler-identifier -n' ;;
    'schedulers set') echo '--binary-folder-paths --enabled --endpoint --force --help --lsf-configuration --manage-host-provisioning --pbs-configuration --provider --scheduler-identifier --slurm-configuration -e' ;;
    'schedulers update') echo '--help --key --scheduler-identifier --value -k -n -v' ;;
    'sso') echo '--help' ;;
    'sso configure') echo '--allow-password-fallback --claim-domains --client-id --client-secret --help --issuer --no-allow-password-fallback --no-strip-domain --scopes --strip-domain --username-claim' ;;
    'sso disable') echo '--allow-password-fallback --help --no-allow-password-fallback' ;;
    'sso instructions') echo '--help --provider' ;;
    'sso status') echo '--help' ;;
    'sso verify') echo '--help' ;;
    'support') echo '--help' ;;
    'support ack') echo '--help' ;;
    'support ack add') echo '--all-pending --help --output --reason --yes' ;;
    'support ack list') echo '--help --output' ;;
    'support ack remove') echo '--all --help --output' ;;
    'support patch') echo '--help' ;;
    'support patch apply') echo '--dry-run --help --output --yes' ;;
    'support patch list') echo '--help --output' ;;
    'support verify') echo '--export-patch --help --ignore-acknowledgements --output --show-unclassified --target' ;;
    'tui') echo '--help --list --output' ;;
    'tui ad') echo '--all-attrs --help --mouse --name --no-mouse --ou' ;;
    'tui prefix-lists') echo '--help --mouse --no-mouse --search --select --view' ;;
    'usb-profile') echo '--help' ;;
    'usb-profile list') echo '--help --output' ;;
    'usb-profile show') echo '--help --output' ;;
    'userprefs') echo '--help' ;;
    'userprefs clear') echo '--apply --help --like --yes' ;;
    'userprefs list') echo '--help --like --output' ;;
    'userprefs reconcile') echo '--apply --help --output --yes' ;;
    'userprefs show') echo '--help --like --output' ;;
    *) return 1 ;;
  esac
}

# Options that take NO value, so the word after them is not an option value.
_edhctl_flags() {
  case "$1" in
    '') echo '--help' ;;
    'ad') echo '--help' ;;
    'ad computers') echo '--help' ;;
    'ad computers expected-name') echo '--help' ;;
    'ad computers explore') echo '--empty --help --no-empty' ;;
    'ad computers list') echo '--help --long --one-level --orphans-only' ;;
    'ad computers prune') echo '--apply --help --yes' ;;
    'ad computers show') echo '--help' ;;
    'ad computers snapshot') echo '--all-attrs --detail --help' ;;
    'ad computers spn-conflict') echo '--help' ;;
    'ad export') echo '--help' ;;
    'ad otp-join') echo '--help' ;;
    'ad otp-join clear') echo '--help --yes' ;;
    'ad otp-join show') echo '--help' ;;
    'ad users') echo '--help' ;;
    'ad users list') echo '--blocked-only --help --nss --one-level' ;;
    'ad users show') echo '--help' ;;
    'ad verify') echo '--help' ;;
    'ad verify bind') echo '--allow-plaintext --apply --help' ;;
    'ad verify directory') echo '--export --help --read-only --write' ;;
    'ad verify replication') echo '--export --help' ;;
    'cache') echo '--help' ;;
    'cache delete') echo '--help' ;;
    'cache get') echo '--help' ;;
    'cache scan') echo '--help' ;;
    'cache set') echo '--help' ;;
    'cert') echo '--help' ;;
    'cert acm-setup') echo '--help' ;;
    'cert list-targets') echo '--help' ;;
    'cert reload') echo '--help' ;;
    'cert renew') echo '--force --help' ;;
    'cert set') echo '--help --now' ;;
    'cert show') echo '--help' ;;
    'config') echo '--help' ;;
    'config get') echo '--help' ;;
    'config history') echo '--help' ;;
    'config key-exists') echo '--help' ;;
    'config rollback') echo '--force --help' ;;
    'config set') echo '--help' ;;
    'config snapshot') echo '--help' ;;
    'crypto') echo '--help' ;;
    'crypto list') echo '--help --policies' ;;
    'crypto report') echo '--actionable-only --exit-code --help --include-nodes --skip-resources' ;;
    'crypto resources') echo '--help' ;;
    'crypto set') echo '--dry-run --force --help --now' ;;
    'crypto show') echo '--help' ;;
    'db') echo '--help' ;;
    'db bloat') echo '--help' ;;
    'db capacity') echo '--help' ;;
    'db connections') echo '--help' ;;
    'db export') echo '--help' ;;
    'db import') echo '--allow-region-mismatch --confirm --dry-run --help' ;;
    'db locks') echo '--help' ;;
    'db pitr') echo '--help' ;;
    'db pitr restore') echo '--confirm --help --latest --no-wait --wait' ;;
    'db pitr window') echo '--help' ;;
    'db schema') echo '--help' ;;
    'db snapshot') echo '--help' ;;
    'db snapshot create') echo '--help --no-wait --wait' ;;
    'db snapshot delete') echo '--confirm --help' ;;
    'db snapshot list') echo '--help' ;;
    'db status') echo '--help' ;;
    'db table-sizes') echo '--help' ;;
    'db upgrade') echo '--dry-run --help --yes' ;;
    'db vacuum') echo '--analyze --dry-run --full --help --no-analyze' ;;
    'filesystems') echo '--help' ;;
    'filesystems apply') echo '--dry-run --force --help' ;;
    'filesystems get') echo '--flatten --help' ;;
    'filesystems set') echo '--force --help' ;;
    'filesystems snapshot') echo '--help' ;;
    'filesystems snapshot create') echo '--help --no-wait --wait' ;;
    'filesystems snapshot delete') echo '--force --help' ;;
    'filesystems snapshot list') echo '--help' ;;
    'filesystems update') echo '--force --help' ;;
    'hardware-profile') echo '--help' ;;
    'hardware-profile bind') echo '--clear --help --yes' ;;
    'hardware-profile list') echo '--help' ;;
    'hardware-profile resolve') echo '--help' ;;
    'hardware-profile show') echo '--help' ;;
    'keys') echo '--help' ;;
    'keys report') echo '--help --reclaimable-only --verbose -v' ;;
    'login-nodes') echo '--help' ;;
    'login-nodes rebuild-bootstrap') echo '--force --help' ;;
    'logs') echo '--help' ;;
    'logs alb') echo '--help' ;;
    'logs alb disable') echo '--help' ;;
    'logs alb download') echo '--help' ;;
    'logs alb enable') echo '--help' ;;
    'logs alb fetch') echo '--help' ;;
    'logs alb list') echo '--help' ;;
    'logs alb purge') echo '--apply --help --yes' ;;
    'logs alb retention') echo '--help' ;;
    'logs alb status') echo '--help' ;;
    'logs hpc') echo '--help' ;;
    'logs hpc fetch') echo '--help' ;;
    'logs hpc list') echo '--help' ;;
    'logs lambda') echo '--help' ;;
    'logs lambda failed') echo '--help' ;;
    'logs lambda fetch') echo '--help' ;;
    'logs lambda list') echo '--help' ;;
    'logs lambda watch') echo '--help' ;;
    'logs web-interface') echo '--help' ;;
    'logs web-interface failed') echo '--help' ;;
    'logs web-interface fetch') echo '--help' ;;
    'logs web-interface watch') echo '--help' ;;
    'mirror') echo '--help' ;;
    'mirror keys') echo '--degraded-only --help' ;;
    'mirror recover') echo '--dry-run --force --help --no-wait' ;;
    'mirror status') echo '--help' ;;
    'nodes') echo '--help' ;;
    'nodes create-alwayson') echo '--help' ;;
    'nodes create-external') echo '--help' ;;
    'nodes delete-alwayson') echo '--force --help' ;;
    'nodes delete-external') echo '--force --help' ;;
    'nodes list') echo '--help' ;;
    'nodes list-alwayson') echo '--help' ;;
    'notifications') echo '--help' ;;
    'notifications list') echo '--help' ;;
    'notifications subscribe') echo '--help' ;;
    'notifications test') echo '--help' ;;
    'notifications unsubscribe') echo '--force --help' ;;
    'pcs') echo '--help' ;;
    'pcs register') echo '--force --help' ;;
    'placement-history') echo '--help' ;;
    'placement-history az') echo '--help' ;;
    'placement-history raw') echo '--help' ;;
    'placement-history summary') echo '--help' ;;
    'prefix-lists') echo '--help' ;;
    'prefix-lists add') echo '--allow-any-source --force --help' ;;
    'prefix-lists adopt') echo '--dry-run --force --help' ;;
    'prefix-lists list') echo '--help' ;;
    'prefix-lists remove') echo '--allow-empty --force --help' ;;
    'prefix-lists show') echo '--help' ;;
    'schedulers') echo '--help' ;;
    'schedulers datastore') echo '--help' ;;
    'schedulers datastore disable') echo '--force --help' ;;
    'schedulers datastore enable') echo '--force --help' ;;
    'schedulers datastore set') echo '--help' ;;
    'schedulers datastore status') echo '--help' ;;
    'schedulers get') echo '--flatten --help' ;;
    'schedulers resources') echo '--apply --help' ;;
    'schedulers set') echo '--force --help' ;;
    'schedulers update') echo '--help' ;;
    'sso') echo '--help' ;;
    'sso configure') echo '--allow-password-fallback --help --no-allow-password-fallback --no-strip-domain --strip-domain' ;;
    'sso disable') echo '--allow-password-fallback --help --no-allow-password-fallback' ;;
    'sso instructions') echo '--help' ;;
    'sso status') echo '--help' ;;
    'sso verify') echo '--help' ;;
    'support') echo '--help' ;;
    'support ack') echo '--help' ;;
    'support ack add') echo '--all-pending --help --yes' ;;
    'support ack list') echo '--help' ;;
    'support ack remove') echo '--all --help' ;;
    'support patch') echo '--help' ;;
    'support patch apply') echo '--dry-run --help --yes' ;;
    'support patch list') echo '--help' ;;
    'support verify') echo '--help --ignore-acknowledgements --show-unclassified' ;;
    'tui') echo '--help --list' ;;
    'tui ad') echo '--all-attrs --help --mouse --no-mouse' ;;
    'tui prefix-lists') echo '--help --mouse --no-mouse' ;;
    'usb-profile') echo '--help' ;;
    'usb-profile list') echo '--help' ;;
    'usb-profile show') echo '--help' ;;
    'userprefs') echo '--help' ;;
    'userprefs clear') echo '--apply --help --yes' ;;
    'userprefs list') echo '--help' ;;
    'userprefs reconcile') echo '--apply --help --yes' ;;
    'userprefs show') echo '--help' ;;
    *) return 1 ;;
  esac
}

# Fixed value sets, from click.Choice.
_edhctl_choices() {
  case "$1|$2" in
    'ad computers explore|--output') echo 'json text yaml' ;;
    'ad computers list|--output') echo 'json text yaml' ;;
    'ad computers prune|--output') echo 'json text yaml' ;;
    'ad computers show|--output') echo 'json text yaml' ;;
    'ad computers snapshot|--output') echo 'json text' ;;
    'ad computers spn-conflict|--output') echo 'json text yaml' ;;
    'ad otp-join show|--output') echo 'json text yaml' ;;
    'ad users list|--output') echo 'json text yaml' ;;
    'ad users show|--output') echo 'json text yaml' ;;
    'ad verify bind|--output') echo 'json text yaml' ;;
    'ad verify directory|--output') echo 'json text yaml' ;;
    'ad verify replication|--output') echo 'json text yaml' ;;
    'cache get|--output') echo 'json text yaml' ;;
    'cert list-targets|--output') echo 'json text yaml' ;;
    'cert show|--output') echo 'json text yaml' ;;
    'config get|--output') echo 'json text yaml' ;;
    'config history|--output') echo 'json text yaml' ;;
    'config snapshot|--output') echo 'json text yaml' ;;
    'config snapshot|-f') echo 'json text yaml' ;;
    'crypto list|--output') echo 'json text yaml' ;;
    'crypto report|--output') echo 'json text yaml' ;;
    'crypto resources|--category') echo 'all at-rest in-transit' ;;
    'crypto resources|--output') echo 'json text yaml' ;;
    'crypto resources|--state') echo 'all attention no-pq-option ok undetermined' ;;
    'crypto set|--output') echo 'json text yaml' ;;
    'crypto set|--setting') echo 'alb_tls_policy opensearch_tls_policy system_crypto_policy' ;;
    'crypto set|-s') echo 'alb_tls_policy opensearch_tls_policy system_crypto_policy' ;;
    'crypto show|--output') echo 'json text yaml' ;;
    'db bloat|--output') echo 'json text' ;;
    'db capacity|--output') echo 'json text' ;;
    'db connections|--output') echo 'json text' ;;
    'db export|--output') echo 'json text' ;;
    'db import|--mode') echo 'replace upsert' ;;
    'db import|--output') echo 'json text' ;;
    'db locks|--output') echo 'json text' ;;
    'db pitr restore|--output') echo 'json text' ;;
    'db pitr restore|--restore-type') echo 'copy-on-write full-copy' ;;
    'db pitr window|--output') echo 'json text' ;;
    'db schema|--output') echo 'json text' ;;
    'db snapshot create|--output') echo 'json text' ;;
    'db snapshot delete|--output') echo 'json text' ;;
    'db snapshot list|--output') echo 'json text' ;;
    'db status|--output') echo 'json text' ;;
    'db table-sizes|--output') echo 'json text' ;;
    'db upgrade|--output') echo 'json text' ;;
    'db vacuum|--output') echo 'json text' ;;
    'filesystems apply|--base-os') echo 'amazonlinux2 amazonlinux2023 amazonlinux2027 rhel10 rhel8 rhel9 rocky10 rocky8 rocky9 ubuntu2204 ubuntu2404 ubuntu2604' ;;
    'filesystems apply|--node-types') echo 'compute_node controller dcv_node login_node target_node' ;;
    'filesystems apply|--output') echo 'json text yaml' ;;
    'filesystems get|--output') echo 'json text yaml' ;;
    'filesystems set|--enabled') echo 'false true' ;;
    'filesystems set|--on-mount-failure') echo 'exit ignore' ;;
    'filesystems set|--provider') echo 'efs fsx_lustre fsx_ontap fsx_openzfs nfs s3' ;;
    'filesystems set|-e') echo 'false true' ;;
    'filesystems set|-f') echo 'exit ignore' ;;
    'filesystems set|-p') echo 'efs fsx_lustre fsx_ontap fsx_openzfs nfs s3' ;;
    'filesystems snapshot create|--output') echo 'json text' ;;
    'filesystems snapshot delete|--output') echo 'json text' ;;
    'filesystems snapshot list|--output') echo 'json text' ;;
    'filesystems update|--key') echo 'cifs_share_name enabled mount_drive_letter mount_options mount_path mount_target svm_file_system_administrators_group svm_netbios_name svm_organizational_unit svm_service_account_secret_arn' ;;
    'filesystems update|--provider') echo 'efs fsx_lustre fsx_ontap fsx_openzfs nfs s3' ;;
    'filesystems update|-k') echo 'cifs_share_name enabled mount_drive_letter mount_options mount_path mount_target svm_file_system_administrators_group svm_netbios_name svm_organizational_unit svm_service_account_secret_arn' ;;
    'filesystems update|-p') echo 'efs fsx_lustre fsx_ontap fsx_openzfs nfs s3' ;;
    'keys report|--output') echo 'json text yaml' ;;
    'login-nodes rebuild-bootstrap|--base-os') echo 'amazonlinux2 amazonlinux2023 amazonlinux2027 rhel10 rhel8 rhel9 rocky10 rocky8 rocky9 ubuntu2204 ubuntu2404 ubuntu2604' ;;
    'logs alb list|--output') echo 'json text' ;;
    'logs alb purge|--output') echo 'json text' ;;
    'logs alb status|--output') echo 'json text' ;;
    'logs hpc fetch|--log-level') echo 'CRITICAL DEBUG ERROR INFO WARNING' ;;
    'logs hpc fetch|--output') echo 'json text' ;;
    'logs hpc list|--output') echo 'json text' ;;
    'logs lambda fetch|--log-level') echo 'CRITICAL DEBUG ERROR INFO WARNING' ;;
    'logs lambda fetch|--output') echo 'json text' ;;
    'logs lambda list|--output') echo 'json text' ;;
    'logs lambda watch|--log-level') echo 'CRITICAL DEBUG ERROR INFO WARNING' ;;
    'logs lambda watch|--sns-topic-trigger-log-level') echo 'CRITICAL ERROR FATAL' ;;
    'logs web-interface fetch|--log-file') echo 'uwsgi web_interface' ;;
    'logs web-interface fetch|--log-level') echo 'CRITICAL DEBUG ERROR INFO WARNING' ;;
    'logs web-interface fetch|--output') echo 'json text' ;;
    'logs web-interface watch|--log-file') echo 'uwsgi web_interface' ;;
    'logs web-interface watch|--log-level') echo 'CRITICAL DEBUG ERROR INFO WARNING' ;;
    'mirror keys|--output') echo 'json text yaml' ;;
    'mirror recover|--failure-mode') echo 'hard soft' ;;
    'mirror recover|--output') echo 'json text yaml' ;;
    'mirror status|--output') echo 'json text yaml' ;;
    'nodes create-alwayson|--base-os') echo 'amazonlinux2 amazonlinux2023 amazonlinux2027 rhel10 rhel8 rhel9 rocky10 rocky8 rocky9 ubuntu2204 ubuntu2404 ubuntu2604' ;;
    'nodes create-alwayson|--spot-allocation-strategy') echo 'capacity-optimized diversified lowest-price' ;;
    'nodes list|--node-lifecycles') echo 'alwayson ondemand' ;;
    'nodes list|--node-types') echo 'compute_node controller dcv_broker dcv_gateway dcv_node login_node target_node' ;;
    'notifications list|--output') echo 'json text yaml' ;;
    'notifications subscribe|--output') echo 'json text yaml' ;;
    'pcs register|--enabled') echo 'false true' ;;
    'prefix-lists add|--output') echo 'json text yaml' ;;
    'prefix-lists adopt|--output') echo 'json text yaml' ;;
    'prefix-lists list|--output') echo 'json text yaml' ;;
    'prefix-lists remove|--output') echo 'json text yaml' ;;
    'prefix-lists show|--output') echo 'json text yaml' ;;
    'schedulers datastore status|--output') echo 'json text yaml' ;;
    'schedulers get|--output') echo 'json text yaml' ;;
    'schedulers resources|--output') echo 'json text yaml' ;;
    'schedulers set|--enabled') echo 'false true' ;;
    'schedulers set|--manage-host-provisioning') echo 'false true' ;;
    'schedulers set|--provider') echo 'aws_pcs lsf openpbs slurm' ;;
    'schedulers set|-e') echo 'false true' ;;
    'schedulers update|--key') echo 'binary_folder_paths enabled endpoint lsf_configuration pbs_configuration slurm_configuration soca_managed_nodes_provisioning' ;;
    'schedulers update|-k') echo 'binary_folder_paths enabled endpoint lsf_configuration pbs_configuration slurm_configuration soca_managed_nodes_provisioning' ;;
    'sso instructions|--provider') echo 'auth0 cognito entra generic keycloak okta' ;;
    'support ack add|--output') echo 'json text yaml' ;;
    'support ack list|--output') echo 'json text yaml' ;;
    'support ack remove|--output') echo 'json text yaml' ;;
    'support patch apply|--output') echo 'json text yaml' ;;
    'support patch list|--output') echo 'json text yaml' ;;
    'support verify|--output') echo 'json text yaml' ;;
    'support verify|--target') echo 'all code installer' ;;
    'tui|--output') echo 'json text yaml' ;;
    'tui prefix-lists|--view') echo 'capacity lists refs' ;;
    'userprefs list|--output') echo 'json text' ;;
    'userprefs reconcile|--output') echo 'json text' ;;
    'userprefs show|--output') echo 'json text' ;;
    *) return 1 ;;
  esac
}

# Seam for value completions that need to read something. Anything added here
# must stay free of an AWS call, or Tab pays for it. Returning non-zero means
# "no opinion" and lets the caller fall through to click.Choice values.
_edhctl_value_words() {
  return 1
}

# Whether a space-separated list ($1) contains an exact word ($2). Kept in pure
# bash rather than grep -w: this runs several times per Tab press, and a leading
# '-' makes a word-boundary regex the wrong tool for the job.
_edhctl_contains() {
  local _candidate
  for _candidate in $1; do
    if [[ ${_candidate} == "$2" ]]; then
      return 0
    fi
  done
  return 1
}

_edhctl_completion() {
  local _cur _prev _word _path _candidate _i _skip_value _words _known
  _cur="${COMP_WORDS[COMP_CWORD]}"
  _prev=""
  if [[ ${COMP_CWORD} -gt 0 ]]; then
    _prev="${COMP_WORDS[COMP_CWORD-1]}"
  fi

  # Resolve how deep into the command tree the cursor sits. A word is only
  # allowed to extend the path when it names a real node, which keeps an option
  # value such as `--output json` from being mistaken for a subcommand.
  _path=""
  _skip_value="no"
  for (( _i=1; _i<COMP_CWORD; _i++ )); do
    _word="${COMP_WORDS[_i]}"
    if [[ ${_skip_value} == "yes" ]]; then
      _skip_value="no"
      continue
    fi
    case "${_word}" in
      -*)
        # An option that takes a value swallows the next word.
        _known="$(_edhctl_options "${_path}" 2>/dev/null)" || _known=""
        if _edhctl_contains "${_known}" "${_word}"; then
          _known="$(_edhctl_flags "${_path}" 2>/dev/null)" || _known=""
          if ! _edhctl_contains "${_known}" "${_word}"; then
            _skip_value="yes"
          fi
        fi
        continue
        ;;
    esac
    _candidate="${_path:+${_path} }${_word}"
    if _edhctl_subcommands "${_candidate}" >/dev/null 2>&1 \
      || _edhctl_options "${_candidate}" >/dev/null 2>&1; then
      _path="${_candidate}"
    fi
  done

  # Completing the value of an option rather than a word of the command itself.
  if [[ -n ${_prev} && ${_prev} == -* ]]; then
    _known="$(_edhctl_options "${_path}" 2>/dev/null)" || _known=""
    if _edhctl_contains "${_known}" "${_prev}"; then
      _words="$(_edhctl_flags "${_path}" 2>/dev/null)" || _words=""
      if ! _edhctl_contains "${_words}" "${_prev}"; then
        _words="$(_edhctl_value_words "${_path}" "${_prev}" 2>/dev/null)" \
          || _words="$(_edhctl_choices "${_path}" "${_prev}" 2>/dev/null)" \
          || _words=""
        if [[ -n ${_words} ]]; then
          COMPREPLY=( $(compgen -W "${_words}" -- "${_cur}") )
        else
          # No known value set. Offer filenames rather than command words,
          # which would always be wrong in a value position.
          COMPREPLY=( $(compgen -f -- "${_cur}") )
        fi
        return 0
      fi
    fi
  fi

  if [[ ${_cur} == -* ]]; then
    _words="$(_edhctl_options "${_path}" 2>/dev/null)" || _words=""
  else
    _words="$(_edhctl_subcommands "${_path}" 2>/dev/null)" || _words=""
    # A leaf command has no subcommands, so its options are the useful answer.
    if [[ -z ${_words} ]]; then
      _words="$(_edhctl_options "${_path}" 2>/dev/null)" || _words=""
    fi
  fi
  COMPREPLY=( $(compgen -W "${_words}" -- "${_cur}") )
  return 0
}

complete -F _edhctl_completion edhctl
complete -F _edhctl_completion socactl

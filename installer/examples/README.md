# Example configuration overlays

Named site shapes to copy from. Nothing in this directory is ever loaded:
the installer globs `local_config_*.yml` in `installer/` only, and that glob
is not recursive, so these sit inert here despite carrying loading names.

To use one, copy it into `installer/`. No rename needed, and every command here
runs from `installer/`:

    cp examples/local_config_arm64_core_nodes.yml .

Or pass it in place without copying:

    ./edh_installer.sh --config examples/local_config_arm64_core_nodes.yml

Layer 2 is sorted by filename, so when you copy more than one, add a numeric
prefix to make the order explicit:

    cp examples/local_config_arm64_core_nodes.yml ./local_config_20_arm64.yml

`local_config_*.yml` is gitignored; a file under `examples/` is tracked, so
treat these as reviewed reference material and keep site secrets out of them.

Layer order, lowest precedence first:

1. `default_config.yml`
2. `local_config_*.yml`, sorted by filename
3. `--config <path>`, repeatable, in the order given
4. `--override key,type,value`

`local_config.example.yml` in the parent directory remains the annotated
template for directory and storage settings.

| File | What it changes |
|---|---|
| `local_config_arm64_core_nodes.yml` | Puts the control plane on Graviton, with one burstable role |

***

Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.

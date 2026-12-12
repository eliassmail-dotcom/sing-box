#!/usr/bin/env python3
"""Reuse pinned upstream run/check CLI, omit unrelated API/tools/daemon registrations."""
from pathlib import Path
import shutil
src=Path("cmd/sing-box")
dst=Path("cmd/openwrt-ram-experiment")
assert not dst.exists()
dst.mkdir()
for name in ("main.go","cmd_run.go","cmd_check.go","cmd_run_userns_linux.go","cmd_netns_holder.go","cmd_version.go","cmd_version_nolx.go"):
    shutil.copyfile(src/name,dst/name)
s=(src/"cmd.go").read_text()
assert s.count('"github.com/sagernet/sing-box/include"')==1 and s.count("include.Context(")==1
s=s.replace('\t"github.com/sagernet/sing-box/include"\n',"").replace("include.Context(","routerContext(")
(dst/"cmd.go").write_text(s)
shutil.copyfile("openwrt-ram/registry.go",dst/"registry.go")

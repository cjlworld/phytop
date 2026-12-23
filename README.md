# phytop

按应用查看 Linux 机器当前占用的实际物理内存。

它把三部分合并在一起：

- cgroup v2 的 `memory.current`：普通 RAM（包含可回收文件缓存）
- cgroup swap 按全局 ZRAM 压缩率折算后的物理占用
- DRM `fdinfo` 中的 AMD GPU `drm-memory-*`（VRAM / GTT / CPU）

## 构建

```bash
cargo build --release
```

## 使用

```bash
phytop
phytop --watch 2
phytop --all
phytop --json
phytop --by-cgroup
phytop --sort gpu
phytop --no-gpu
```

`--json` 中所有内存值都是字节。

## 口径

- `RAM`：叶 cgroup 的 `memory.current`，包含可回收文件缓存。
- `CACHE`：上述 `RAM` 中属于 `memory.stat` 的 `file` 部分，是子集。
- `ZRAM`：`memory.swap.current * (全局 ZRAM 物理内存 / SwapUsed)`。
- `GPU`：按 DRM `drm-client-id` 去重后的 VRAM + GTT + CPU 显存。
- `TOTAL`：`RAM + ZRAM + GPU`。

工具不修改系统，也不需要 root。部分 root 进程的 `fdinfo` 不可读时，对应 GPU 内存会落在“unattributed GPU”。


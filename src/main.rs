use std::collections::{HashMap, HashSet};
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{self, Write as IoWrite};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortKey {
    Total,
    Ram,
    Zram,
    Gpu,
    Name,
}

struct Options {
    json: bool,
    by_cgroup: bool,
    watch: Option<f64>,
    limit: usize,
    sort: SortKey,
    gpu: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            json: false,
            by_cgroup: false,
            watch: None,
            limit: 20,
            sort: SortKey::Total,
            gpu: true,
        }
    }
}

#[derive(Default, Clone)]
struct MemInfo {
    mem_total: u64,
    mem_free: u64,
    mem_available: u64,
    swap_total: u64,
    swap_free: u64,
    gpu_active: Option<u64>,
}

#[derive(Clone)]
struct ProcInfo {
    comm: String,
    exe: Option<String>,
    rss: u64,
}

#[derive(Default)]
struct ProcSnapshot {
    by_cgroup: HashMap<String, Vec<ProcInfo>>,
    pid_cgroup: HashMap<u32, String>,
}

#[derive(Clone)]
struct AppRow {
    key: String,
    name: String,
    ram: u64,
    cache: u64,
    anon: u64,
    kernel: u64,
    swap: u64,
    zram: u64,
    gpu: u64,
    total: u64,
    cgroups: usize,
}

impl AppRow {
    fn new(key: String, name: String) -> Self {
        Self {
            key,
            name,
            ram: 0,
            cache: 0,
            anon: 0,
            kernel: 0,
            swap: 0,
            zram: 0,
            gpu: 0,
            total: 0,
            cgroups: 0,
        }
    }
}

struct Sample {
    timestamp: u64,
    info: MemInfo,
    rows: Vec<AppRow>,
    apps_total: u64,
    physical_used: u64,
    swap_used: u64,
    cgroup_swap_total: u64,
    zram_physical_total: u64,
    zram_factor: f64,
    gpu_attributed_total: u64,
    gpu_active_total: u64,
    gpu_unattributed: u64,
    zram_unattributed: u64,
    swap_unattributed_logical: u64,
    system_residual: u64,
}

struct GpuClient {
    bytes: u64,
    cgroup: String,
}

fn main() {
    match run() {
        Ok(()) => {}
        Err(err) => {
            eprintln!("phytop: {err}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<(), String> {
    let opts = parse_args()?;
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    if let Some(interval) = opts.watch {
        loop {
            let sample = collect_sample(&opts)?;
            let result = if opts.json {
                render_json(&mut out, &sample, false)
            } else {
                write!(out, "\x1b[2J\x1b[H").and_then(|_| render_table(&mut out, &sample, &opts))
            };
            if let Err(err) = result.and_then(|_| out.flush()) {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(format!("failed to write output: {err}"));
            }
            thread::sleep(Duration::from_secs_f64(interval));
        }
    }

    let sample = collect_sample(&opts)?;
    let result = if opts.json {
        render_json(&mut out, &sample, true)
    } else {
        render_table(&mut out, &sample, &opts)
    };
    if let Err(err) = result.and_then(|_| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(format!("failed to write output: {err}"));
    }
    Ok(())
}

fn parse_args() -> Result<Options, String> {
    let mut opts = Options::default();
    let mut args = env::args().skip(1).peekable();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("phytop {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--json" => opts.json = true,
            "--by-cgroup" => opts.by_cgroup = true,
            "--no-gpu" => opts.gpu = false,
            "--all" => opts.limit = 0,
            "--watch" => {
                let secs = if let Some(next) = args.peek() {
                    if !next.starts_with('-') {
                        let raw = args.next().unwrap();
                        parse_interval(&raw)?
                    } else {
                        2.0
                    }
                } else {
                    2.0
                };
                opts.watch = Some(secs);
            }
            "--limit" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--limit requires an integer".to_string())?;
                opts.limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit value: {raw}"))?;
            }
            "--sort" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--sort requires total|ram|zram|gpu|name".to_string())?;
                opts.sort = parse_sort(&raw)?;
            }
            _ if arg.starts_with("--watch=") => {
                opts.watch = Some(parse_interval(&arg["--watch=".len()..])?);
            }
            _ if arg.starts_with("--limit=") => {
                opts.limit = arg["--limit=".len()..]
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit value: {arg}"))?;
            }
            _ if arg.starts_with("--sort=") => {
                opts.sort = parse_sort(&arg["--sort=".len()..])?;
            }
            _ => return Err(format!("unknown argument: {arg} (use --help for options)")),
        }
    }

    Ok(opts)
}

fn parse_interval(raw: &str) -> Result<f64, String> {
    let secs = raw
        .parse::<f64>()
        .map_err(|_| format!("invalid watch interval: {raw}"))?;
    if !secs.is_finite() || secs < 0.1 {
        return Err("watch interval must be >= 0.1 seconds".to_string());
    }
    Ok(secs)
}

fn parse_sort(raw: &str) -> Result<SortKey, String> {
    match raw.to_ascii_lowercase().as_str() {
        "total" => Ok(SortKey::Total),
        "ram" => Ok(SortKey::Ram),
        "zram" | "swap" => Ok(SortKey::Zram),
        "gpu" => Ok(SortKey::Gpu),
        "name" => Ok(SortKey::Name),
        _ => Err(format!(
            "invalid --sort value: {raw} (expected total|ram|zram|gpu|name)"
        )),
    }
}

fn print_help() {
    println!(
        "\
phytop - physical memory usage by application

Usage:
  phytop [OPTIONS]

Options:
  --json             Output JSON (all memory values are bytes)
  --watch [SECS]     Refresh continuously, default: 2 seconds
  --by-cgroup        Show each leaf cgroup without app grouping
  --limit N          Show top N rows, default: 20; 0 shows all
  --all              Same as --limit 0
  --sort KEY         Sort by total|ram|zram|gpu|name, default: total
  --no-gpu           Skip /proc/*/fdinfo GPU scanning
  -h, --help         Show this help
  -V, --version      Show version

Columns:
  RAM     cgroup memory.current, including reclaimable file cache
  CACHE   file cache inside RAM (subset of RAM)
  ZRAM    cgroup swap converted to physical memory using the global ZRAM ratio
  GPU     DRM client VRAM + GTT + CPU memory
  TOTAL   RAM + ZRAM + GPU

Notes:
  Reads /proc, /sys/fs/cgroup, and /sys/block/zram*. Does not modify the system.
  Docker container names are resolved with `docker ps`; otherwise a short container ID is shown.
"
    );
}

fn collect_sample(opts: &Options) -> Result<Sample, String> {
    let info = read_meminfo()?;
    let snapshot = collect_process_snapshot();
    let docker_names = discover_docker_names();
    let leaf_paths = collect_leaf_cgroups(Path::new(CGROUP_ROOT));

    let mut apps: HashMap<String, AppRow> = HashMap::new();
    let mut group_cache: HashMap<String, (String, String)> = HashMap::new();
    let mut leaf_ram_total = 0u64;
    let mut cgroup_swap_total = 0u64;

    for cg_path in leaf_paths {
        let dir = Path::new(CGROUP_ROOT).join(cg_path.trim_start_matches('/'));
        let current = read_u64_file(&dir.join("memory.current")).unwrap_or(0);
        let swap = read_u64_file(&dir.join("memory.swap.current")).unwrap_or(0);
        if current == 0 && swap == 0 {
            continue;
        }

        let (anon, file, kernel) = read_memory_stat(&dir);
        let procs = snapshot
            .by_cgroup
            .get(&cg_path)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (key, name) = if opts.by_cgroup {
            (format!("cgroup:{cg_path}"), decode_systemd(&cg_path))
        } else {
            classify_cgroup(&cg_path, procs, &docker_names)
        };
        group_cache.insert(cg_path.clone(), (key.clone(), name.clone()));

        let app = apps
            .entry(key.clone())
            .or_insert_with(|| AppRow::new(key, name));
        app.ram += current;
        app.anon += anon;
        app.cache += file;
        app.kernel += kernel;
        app.swap += swap;
        app.cgroups += 1;

        leaf_ram_total += current;
        cgroup_swap_total += swap;
    }

    let (zram_physical_total, _zram_logical_original) = read_zram_stats();
    let swap_used = info.swap_total.saturating_sub(info.swap_free);
    let zram_factor = if swap_used > 0 {
        zram_physical_total as f64 / swap_used as f64
    } else {
        0.0
    };

    let mut gpu_attributed_total = 0u64;
    if opts.gpu {
        for (cg_path, bytes) in collect_gpu_clients(&snapshot) {
            let (key, name) = if let Some(existing) = group_cache.get(&cg_path) {
                existing.clone()
            } else {
                let procs = snapshot
                    .by_cgroup
                    .get(&cg_path)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let pair = if opts.by_cgroup {
                    (format!("cgroup:{cg_path}"), decode_systemd(&cg_path))
                } else {
                    classify_cgroup(&cg_path, procs, &docker_names)
                };
                group_cache.insert(cg_path.clone(), pair.clone());
                pair
            };
            let app = apps
                .entry(key.clone())
                .or_insert_with(|| AppRow::new(key, name));
            app.gpu += bytes;
            gpu_attributed_total += bytes;
        }
    }

    let mut rows: Vec<AppRow> = apps.into_values().collect();
    for row in &mut rows {
        row.zram = (row.swap as f64 * zram_factor).round() as u64;
        row.total = row.ram + row.zram + row.gpu;
    }
    sort_rows(&mut rows, opts.sort);

    let apps_total = rows.iter().map(|r| r.total).sum::<u64>();
    let leaf_zram_total = rows.iter().map(|r| r.zram).sum::<u64>();
    let zram_unattributed = zram_physical_total.saturating_sub(leaf_zram_total);
    let swap_unattributed_logical = swap_used.saturating_sub(cgroup_swap_total);
    let gpu_active_total = info.gpu_active.unwrap_or(gpu_attributed_total);
    let gpu_unattributed = gpu_active_total.saturating_sub(gpu_attributed_total);
    let physical_used = info.mem_total.saturating_sub(info.mem_free);
    let known_physical = leaf_ram_total
        .saturating_add(zram_physical_total)
        .saturating_add(gpu_active_total);
    let system_residual = physical_used.saturating_sub(known_physical);

    Ok(Sample {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        info,
        rows,
        apps_total,
        physical_used,
        swap_used,
        cgroup_swap_total,
        zram_physical_total,
        zram_factor,
        gpu_attributed_total,
        gpu_active_total,
        gpu_unattributed,
        zram_unattributed,
        swap_unattributed_logical,
        system_residual,
    })
}

fn sort_rows(rows: &mut [AppRow], key: SortKey) {
    rows.sort_by(|a, b| match key {
        SortKey::Total => b
            .total
            .cmp(&a.total)
            .then_with(|| b.ram.cmp(&a.ram))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
        SortKey::Ram => b.ram.cmp(&a.ram).then_with(|| b.total.cmp(&a.total)),
        SortKey::Zram => b.zram.cmp(&a.zram).then_with(|| b.total.cmp(&a.total)),
        SortKey::Gpu => b.gpu.cmp(&a.gpu).then_with(|| b.total.cmp(&a.total)),
        SortKey::Name => a
            .name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| b.total.cmp(&a.total)),
    });
}

fn read_meminfo() -> Result<MemInfo, String> {
    let text = fs::read_to_string("/proc/meminfo")
        .map_err(|e| format!("failed to read /proc/meminfo: {e}"))?;
    let mut info = MemInfo::default();

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(value_kb) = value.parse::<u64>() else {
            continue;
        };
        let bytes = value_kb.saturating_mul(1024);
        match key {
            "MemTotal" => info.mem_total = bytes,
            "MemFree" => info.mem_free = bytes,
            "MemAvailable" => info.mem_available = bytes,
            "SwapTotal" => info.swap_total = bytes,
            "SwapFree" => info.swap_free = bytes,
            "GPUActive" => info.gpu_active = Some(bytes),
            _ => {}
        }
    }

    if info.mem_total == 0 {
        return Err("MemTotal missing from /proc/meminfo".to_string());
    }
    Ok(info)
}

fn collect_process_snapshot() -> ProcSnapshot {
    let mut snapshot = ProcSnapshot::default();
    let Ok(entries) = fs::read_dir("/proc") else {
        return snapshot;
    };

    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(cgroup_text) = fs::read_to_string(proc_dir.join("cgroup")) else {
            continue;
        };
        let Some(cg_path) = parse_cgroup_path(&cgroup_text) else {
            continue;
        };
        let comm = fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let exe = fs::read_link(proc_dir.join("exe")).ok().map(|p| {
            p.to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string()
        });
        let rss = read_proc_rss(&proc_dir);

        snapshot.pid_cgroup.insert(pid, cg_path.clone());
        snapshot
            .by_cgroup
            .entry(cg_path)
            .or_default()
            .push(ProcInfo { comm, exe, rss });
    }

    snapshot
}

fn parse_cgroup_path(text: &str) -> Option<String> {
    let line = text.lines().next()?;
    let mut parts = line.splitn(3, ':');
    let _hierarchy = parts.next()?;
    let _controllers = parts.next()?;
    let path = parts.next()?.trim();
    if path.is_empty() {
        return None;
    }
    if path.starts_with('/') {
        Some(path.to_string())
    } else {
        Some(format!("/{path}"))
    }
}

fn read_proc_rss(proc_dir: &Path) -> u64 {
    let Ok(status) = fs::read_to_string(proc_dir.join("status")) else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

fn collect_leaf_cgroups(root: &Path) -> Vec<String> {
    let mut all = Vec::new();
    walk_cgroups(root, root, &mut all);
    let all_set: HashSet<PathBuf> = all.iter().cloned().collect();
    let mut non_leaf = HashSet::new();

    for path in &all {
        let mut parent = path.parent();
        while let Some(p) = parent {
            if p == root {
                break;
            }
            if all_set.contains(p) {
                non_leaf.insert(p.to_path_buf());
            }
            parent = p.parent();
        }
    }

    let mut result: Vec<String> = all
        .into_iter()
        .filter(|p| !non_leaf.contains(p))
        .filter_map(|p| {
            p.strip_prefix(root)
                .ok()
                .map(|rel| format!("/{}", rel.display()))
        })
        .collect();
    result.sort();
    result
}

fn walk_cgroups(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
    if dir != root && dir.join("memory.current").exists() {
        out.push(dir.to_path_buf());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            walk_cgroups(&entry.path(), root, out);
        }
    }
}

fn read_memory_stat(dir: &Path) -> (u64, u64, u64) {
    let mut anon = 0u64;
    let mut file = 0u64;
    let mut kernel = 0u64;
    let Ok(text) = fs::read_to_string(dir.join("memory.stat")) else {
        return (anon, file, kernel);
    };
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "anon" => anon = value,
            "file" => file = value,
            "kernel" => kernel = value,
            _ => {}
        }
    }
    (anon, file, kernel)
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

fn read_zram_stats() -> (u64, u64) {
    let mut physical = 0u64;
    let mut original = 0u64;
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return (physical, original);
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("zram") {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path().join("mm_stat")) else {
            continue;
        };
        let values: Vec<u64> = text
            .split_whitespace()
            .filter_map(|v| v.parse::<u64>().ok())
            .collect();
        if values.len() >= 3 {
            original = original.saturating_add(values[0]);
            physical = physical.saturating_add(values[2]);
        }
    }
    (physical, original)
}

fn discover_docker_names() -> HashMap<String, String> {
    let mut names = HashMap::new();
    let Ok(output) = Command::new("docker")
        .args([
            "ps",
            "-a",
            "--no-trunc",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Image}}",
        ])
        .output()
    else {
        return names;
    };
    if !output.status.success() {
        return names;
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.split('\t');
        let (Some(id), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        names.insert(id.to_string(), name.to_string());
    }
    names
}

fn collect_gpu_clients(snapshot: &ProcSnapshot) -> Vec<(String, u64)> {
    let mut clients: HashMap<String, GpuClient> = HashMap::new();

    for (pid, cgroup) in &snapshot.pid_cgroup {
        let fd_dir = PathBuf::from(format!("/proc/{pid}/fd"));
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if !target.to_string_lossy().starts_with("/dev/dri/") {
                continue;
            }
            let Some(fd_name) = fd.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let fdinfo = PathBuf::from(format!("/proc/{pid}/fdinfo/{fd_name}"));
            let Ok(text) = fs::read_to_string(fdinfo) else {
                continue;
            };
            let Some((client_key, bytes)) = parse_drm_fdinfo(&text, *pid, &fd_name) else {
                continue;
            };

            match clients.get_mut(&client_key) {
                Some(existing) => {
                    if bytes > existing.bytes {
                        existing.bytes = bytes;
                        existing.cgroup = cgroup.clone();
                    }
                }
                None => {
                    clients.insert(
                        client_key,
                        GpuClient {
                            bytes,
                            cgroup: cgroup.clone(),
                        },
                    );
                }
            }
        }
    }

    let mut result: Vec<(String, u64)> = clients
        .into_values()
        .filter(|client| client.bytes > 0)
        .map(|client| (client.cgroup, client.bytes))
        .collect();
    result.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    result
}

fn parse_drm_fdinfo(text: &str, pid: u32, fd_name: &str) -> Option<(String, u64)> {
    let mut driver = String::new();
    let mut pdev = String::new();
    let mut client_id = String::new();
    let mut memory_sum = 0u64;
    let mut resident_sum = 0u64;
    let mut saw_drm = false;

    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "drm-driver" => {
                driver = value.to_string();
                saw_drm = true;
            }
            "drm-pdev" => pdev = value.to_string(),
            "drm-client-id" => client_id = value.to_string(),
            "drm-memory-vram" | "drm-memory-gtt" | "drm-memory-cpu" => {
                memory_sum = memory_sum.saturating_add(parse_size_bytes(value));
            }
            "drm-resident-vram" | "drm-resident-gtt" | "drm-resident-cpu" => {
                resident_sum = resident_sum.saturating_add(parse_size_bytes(value));
            }
            _ => {}
        }
    }

    if !saw_drm {
        return None;
    }
    let bytes = memory_sum.max(resident_sum);
    if bytes == 0 {
        return None;
    }
    let key = if client_id.is_empty() {
        format!("{driver}:{pdev}:pid:{pid}:fd:{fd_name}")
    } else {
        format!("{driver}:{pdev}:{client_id}")
    };
    Some((key, bytes))
}

fn parse_size_bytes(raw: &str) -> u64 {
    let mut parts = raw.split_whitespace();
    let Some(number) = parts.next() else {
        return 0;
    };
    let Ok(value) = number.parse::<f64>() else {
        return 0;
    };
    let unit = parts.next().unwrap_or("B").to_ascii_lowercase();
    let multiplier = match unit.as_str() {
        "kib" | "kb" => 1024.0,
        "mib" | "mb" => 1024.0 * 1024.0,
        "gib" | "gb" => 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (value * multiplier).round() as u64
}

fn classify_cgroup(
    cg_path: &str,
    procs: &[ProcInfo],
    docker_names: &HashMap<String, String>,
) -> (String, String) {
    if let Some(id) = docker_id_from_path(cg_path) {
        if let Some(name) = lookup_docker_name(docker_names, &id) {
            return (format!("container:{name}"), name.to_string());
        }
        let short = &id[..id.len().min(12)];
        return (format!("container:{short}"), format!("container {short}"));
    }

    if procs.is_empty() {
        return (
            "cgroup:unattributed".to_string(),
            "unattributed cgroup".to_string(),
        );
    }

    let decoded = decode_systemd(cg_path);
    let lower_path = decoded.to_lowercase();
    let blob = process_blob(procs);

    if lower_path.contains("org.chromium.chromium-") || lower_path.contains("com.google.chrome-") {
        if let Some(known) = identify_known_app(&blob) {
            return (known.0.to_string(), known.1.to_string());
        }
    }

    if lower_path.contains("app-chatgpt") || lower_path.contains("chatgpt") {
        return ("chatgpt".to_string(), "ChatGPT / Codex".to_string());
    }
    if lower_path.contains("app-wechat") || lower_path.contains("wechat") {
        return ("wechat".to_string(), "WeChat".to_string());
    }
    if lower_path.contains("app-google-chrome")
        || lower_path.contains("google-chrome")
        || lower_path.contains("com.google.chrome")
    {
        return ("chrome".to_string(), "Google Chrome".to_string());
    }
    if lower_path.contains("ghostty") {
        return ("ghostty".to_string(), "Ghostty".to_string());
    }
    if lower_path.contains("plasma-plasmashell") {
        return ("plasma-shell".to_string(), "Plasma Shell".to_string());
    }
    if lower_path.contains("plasma-kwin_wayland") {
        return ("plasma-wayland".to_string(), "Plasma / Wayland".to_string());
    }
    if lower_path.contains("plasma-systemmonitor") || lower_path.contains("plasma-system-monitor") {
        return (
            "plasma-system-monitor".to_string(),
            "Plasma System Monitor".to_string(),
        );
    }
    if lower_path.contains("com.tarocub.host") {
        return ("tarocub".to_string(), "Tarocub".to_string());
    }
    if lower_path.contains("org.kde.dolphin") {
        return ("dolphin".to_string(), "Dolphin".to_string());
    }
    if lower_path.contains("transmission") {
        return ("transmission".to_string(), "Transmission".to_string());
    }
    if lower_path.contains("systemd-journald") {
        return ("journald".to_string(), "journald".to_string());
    }
    if lower_path.contains("docker.service") || lower_path.contains("containerd.service") {
        return (
            "docker-runtime".to_string(),
            "Docker / containerd".to_string(),
        );
    }
    if lower_path.contains("sing-box") {
        return ("sing-box".to_string(), "sing-box".to_string());
    }
    if lower_path.contains("tailscaled") {
        return ("tailscaled".to_string(), "tailscaled".to_string());
    }

    if let Some(known) = identify_known_app(&blob) {
        return (known.0.to_string(), known.1.to_string());
    }

    generic_group_from_path(&decoded, procs)
}

fn docker_id_from_path(cg_path: &str) -> Option<String> {
    for component in cg_path.split('/') {
        if let Some(rest) = component.strip_prefix("docker-") {
            let id = rest.strip_suffix(".scope").unwrap_or(rest);
            if id.len() >= 12 && id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(id.to_string());
            }
        }
    }
    None
}

fn lookup_docker_name<'a>(names: &'a HashMap<String, String>, id: &str) -> Option<&'a str> {
    if let Some(name) = names.get(id) {
        return Some(name);
    }
    names
        .iter()
        .find(|(key, _)| key.starts_with(id) || id.starts_with(key.as_str()))
        .map(|(_, value)| value.as_str())
}

fn process_blob(procs: &[ProcInfo]) -> String {
    let mut blob = String::new();
    for proc_info in procs {
        blob.push_str(&proc_info.comm.to_lowercase());
        blob.push(' ');
        if let Some(exe) = &proc_info.exe {
            blob.push_str(&exe.to_lowercase());
            blob.push(' ');
        }
    }
    blob
}

fn identify_known_app(blob: &str) -> Option<(&'static str, &'static str)> {
    if blob.contains("chatgpt") || blob.contains("codex") {
        return Some(("chatgpt", "ChatGPT / Codex"));
    }
    if blob.contains("wechat")
        || blob.contains("wxocr")
        || blob.contains("wxutility")
        || blob.contains("wxplayer")
    {
        return Some(("wechat", "WeChat"));
    }
    if blob.contains("chrome") {
        return Some(("chrome", "Google Chrome"));
    }
    if blob.contains("ghostty") {
        return Some(("ghostty", "Ghostty"));
    }
    None
}

fn generic_group_from_path(decoded_path: &str, procs: &[ProcInfo]) -> (String, String) {
    let mut base = decoded_path.rsplit('/').next().unwrap_or("").to_string();
    if let Some(rest) = base.strip_prefix("app-") {
        base = rest.to_string();
    }
    if let Some(index) = base.find('@') {
        base.truncate(index);
    }
    for suffix in [".service", ".scope", ".socket"] {
        if base.ends_with(suffix) {
            base.truncate(base.len() - suffix.len());
        }
    }

    if base.is_empty() || base == "main" || base.starts_with("run-") {
        if let Some(proc_info) = dominant_process(procs) {
            let label = process_display_name(proc_info);
            return (slugify(&label), label);
        }
    }

    if let Some(stripped) = strip_numeric_suffix(&base) {
        if !stripped.is_empty() {
            base = stripped.to_string();
        }
    }
    let label = base.replace('_', " ");
    (slugify(&label), label)
}

fn dominant_process(procs: &[ProcInfo]) -> Option<&ProcInfo> {
    procs.iter().max_by(|a, b| {
        a.rss
            .cmp(&b.rss)
            .then_with(|| a.comm.len().cmp(&b.comm.len()))
    })
}

fn process_display_name(proc_info: &ProcInfo) -> String {
    let mut blob = proc_info.comm.to_lowercase();
    if let Some(exe) = &proc_info.exe {
        blob.push(' ');
        blob.push_str(&exe.to_lowercase());
    }
    if let Some((_, name)) = identify_known_app(&blob) {
        return name.to_string();
    }
    if let Some(exe) = &proc_info.exe {
        if let Some(name) = Path::new(exe).file_name().and_then(|s| s.to_str()) {
            let name = name.trim_end_matches(" (deleted)");
            if !name.is_empty() {
                return name.to_string();
            }
        }
    }
    if proc_info.comm.is_empty() {
        "unknown".to_string()
    } else {
        proc_info.comm.clone()
    }
}

fn strip_numeric_suffix(value: &str) -> Option<&str> {
    let index = value.rfind('-')?;
    let suffix = &value[index + 1..];
    if suffix.len() >= 4 && suffix.bytes().all(|b| b.is_ascii_digit()) {
        Some(&value[..index])
    } else {
        None
    }
}

fn slugify(value: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

fn decode_systemd(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let (Some(high), Some(low)) = (hex_value(bytes[i + 2]), hex_value(bytes[i + 3])) {
                out.push((high << 4) | low);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn render_table<W: IoWrite>(out: &mut W, sample: &Sample, opts: &Options) -> io::Result<()> {
    writeln!(
        out,
        "phytop  {}  |  physical used {} / {}  |  available {}",
        format_utc(sample.timestamp),
        format_bytes(sample.physical_used),
        format_bytes(sample.info.mem_total),
        format_bytes(sample.info.mem_available)
    )?;
    let zram_ratio = if sample.zram_factor > 0.0 {
        1.0 / sample.zram_factor
    } else {
        0.0
    };
    writeln!(
        out,
        "swap {} logical -> {} ZRAM physical ({:.2}x)  |  GPU active {}  |  attributed {}",
        format_bytes(sample.swap_used),
        format_bytes(sample.zram_physical_total),
        zram_ratio,
        format_bytes(sample.gpu_active_total),
        format_bytes(sample.gpu_attributed_total)
    )?;
    writeln!(out)?;

    let shown = if opts.limit == 0 {
        sample.rows.len()
    } else {
        sample.rows.len().min(opts.limit)
    };
    let max_name = sample
        .rows
        .iter()
        .take(shown)
        .map(|row| row.name.chars().count())
        .max()
        .unwrap_or(12);
    let label_width = max_name.clamp(24, 52);

    writeln!(
        out,
        "{:<width$} {:>10} {:>10} {:>10} {:>10} {:>10}",
        "APPLICATION",
        "RAM",
        "CACHE",
        "ZRAM",
        "GPU",
        "TOTAL",
        width = label_width
    )?;
    writeln!(out, "{}", "-".repeat(label_width + 5 * 11 + 1))?;

    for row in sample.rows.iter().take(shown) {
        let label = truncate_label(&row.name, label_width);
        writeln!(
            out,
            "{:<width$} {:>10} {:>10} {:>10} {:>10} {:>10}",
            label,
            format_bytes(row.ram),
            format_subset(row.cache),
            format_bytes(row.zram),
            format_subset(row.gpu),
            format_bytes(row.total),
            width = label_width
        )?;
    }

    if sample.rows.len() > shown {
        writeln!(
            out,
            "... {} smaller applications hidden (use --all to show)",
            sample.rows.len() - shown
        )?;
    }

    let accounted = sample
        .apps_total
        .saturating_add(sample.zram_unattributed)
        .saturating_add(sample.gpu_unattributed)
        .saturating_add(sample.system_residual);
    writeln!(out)?;
    writeln!(
        out,
        "Applications total: {}  |  {} groups",
        format_bytes(sample.apps_total),
        sample.rows.len()
    )?;
    writeln!(
        out,
        "Unattributed ZRAM: {}  |  logical swap {} (tmpfs / parent cgroup)",
        format_bytes(sample.zram_unattributed),
        format_bytes(sample.swap_unattributed_logical)
    )?;
    if sample.gpu_unattributed > 0 {
        writeln!(
            out,
            "Unattributed GPU: {}",
            format_bytes(sample.gpu_unattributed)
        )?;
    }
    writeln!(
        out,
        "System / kernel / uncharged cache residual: {}",
        format_bytes(sample.system_residual)
    )?;
    writeln!(
        out,
        "Reconciled physical: {}  |  physical used: {}",
        format_bytes(accounted),
        format_bytes(sample.physical_used)
    )?;
    writeln!(
        out,
        "RAM includes reclaimable file cache; CACHE is a subset of RAM."
    )?;
    Ok(())
}

fn render_json<W: IoWrite>(out: &mut W, sample: &Sample, pretty: bool) -> io::Result<()> {
    let mut json = String::new();
    if pretty {
        json.push_str("{\n");
        write!(
            &mut json,
            "  \"timestamp_unix\": {},\n  \"summary\": {{\n",
            sample.timestamp
        )
        .unwrap();
        write_summary_json(&mut json, sample, "    ");
        json.push_str("  },\n  \"applications\": [\n");
    } else {
        json.push_str("{\"timestamp_unix\":");
        write!(&mut json, "{}", sample.timestamp).unwrap();
        json.push_str(",\"summary\":{");
        write_summary_json(&mut json, sample, "");
        json.push_str("},\"applications\":[");
    }

    for (index, row) in sample.rows.iter().enumerate() {
        if index > 0 {
            json.push(',');
            if pretty {
                json.push('\n');
            }
        } else if pretty {
            json.push('\n');
        }
        if pretty {
            json.push_str("    ");
        }
        json.push('{');
        write!(
            &mut json,
            "\"name\":\"{}\",\"key\":\"{}\",\"ram\":{},\"cache\":{},\"anon\":{},\"kernel\":{},\"swap\":{},\"zram\":{},\"gpu\":{},\"total\":{},\"cgroups\":{}",
            json_escape(&row.name),
            json_escape(&row.key),
            row.ram,
            row.cache,
            row.anon,
            row.kernel,
            row.swap,
            row.zram,
            row.gpu,
            row.total,
            row.cgroups
        )
        .unwrap();
        json.push('}');
    }

    if pretty {
        json.push_str("\n  ]\n}\n");
    } else {
        json.push_str("]}\n");
    }
    out.write_all(json.as_bytes())
}

fn write_summary_json(json: &mut String, sample: &Sample, prefix: &str) {
    if !prefix.is_empty() {
        json.push_str(prefix);
    }
    write!(
        json,
        "\"mem_total\":{},\"mem_free\":{},\"mem_available\":{},\"physical_used\":{},\"swap_used\":{},\"cgroup_swap\":{},\"zram_physical\":{},\"zram_factor\":{:.6},\"apps_total\":{},\"unattributed_zram\":{},\"unattributed_swap_logical\":{},\"gpu_active\":{},\"gpu_attributed\":{},\"gpu_unattributed\":{},\"system_residual\":{}",
        sample.info.mem_total,
        sample.info.mem_free,
        sample.info.mem_available,
        sample.physical_used,
        sample.swap_used,
        sample.cgroup_swap_total,
        sample.zram_physical_total,
        sample.zram_factor,
        sample.apps_total,
        sample.zram_unattributed,
        sample.swap_unattributed_logical,
        sample.gpu_active_total,
        sample.gpu_attributed_total,
        sample.gpu_unattributed,
        sample.system_residual
    )
    .unwrap();
    if !prefix.is_empty() {
        json.push('\n');
    }
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                write!(&mut out, "\\u{:04x}", c as u32).unwrap();
            }
            c => out.push(c),
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let value = bytes as f64;
    if value >= GIB {
        format!("{:.2} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.0} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_subset(bytes: u64) -> String {
    if bytes == 0 {
        "-".to_string()
    } else {
        format_bytes(bytes)
    }
}

fn truncate_label(value: &str, width: usize) -> String {
    let count = value.chars().count();
    if count <= width {
        return value.to_string();
    }
    if width <= 2 {
        return ".".repeat(width);
    }
    let mut out: String = value.chars().take(width - 2).collect();
    out.push_str("..");
    out
}

fn format_utc(timestamp: u64) -> String {
    let days = (timestamp / 86_400) as i64;
    let seconds_of_day = timestamp % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + if month <= 2 { 1 } else { 0 };
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_systemd_escapes() {
        assert_eq!(
            decode_systemd(r"app-google\x2dchrome@abc.service"),
            "app-google-chrome@abc.service"
        );
        assert_eq!(
            decode_systemd(r"plasma\x2dsystemmonitor@x.service"),
            "plasma-systemmonitor@x.service"
        );
    }

    #[test]
    fn parses_drm_sizes() {
        assert_eq!(parse_size_bytes("1024 KiB"), 1_048_576);
        assert_eq!(parse_size_bytes("2 MiB"), 2 * 1_048_576);
        assert_eq!(parse_size_bytes("4096"), 4096);
        assert_eq!(parse_size_bytes("bogus KiB"), 0);
    }

    #[test]
    fn formats_utc_epoch() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(86_400), "1970-01-02 00:00:00 UTC");
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1024), "1 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
    }

    #[test]
    fn strips_numeric_scope_suffix() {
        assert_eq!(
            strip_numeric_suffix("org.kde.dolphin-757070"),
            Some("org.kde.dolphin")
        );
        assert_eq!(strip_numeric_suffix("systemd-timesyncd"), None);
    }
}

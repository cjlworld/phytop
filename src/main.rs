use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::io::{self, Write as IoWrite};
use std::os::unix::fs::PermissionsExt;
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
    flatpak_id: Option<String>,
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

#[derive(Clone, Debug)]
struct IdentityChoice {
    rank: u8,
    key: String,
    label: String,
}

#[derive(Clone, Debug)]
struct AppIdentity {
    tokens: Vec<String>,
    choices: Vec<IdentityChoice>,
}

impl AppIdentity {
    fn best(&self) -> &IdentityChoice {
        self.choices
            .iter()
            .min_by(|a, b| identity_cmp(a, b))
            .expect("cgroup identity must have at least one choice")
    }
}

fn identity_cmp(a: &IdentityChoice, b: &IdentityChoice) -> std::cmp::Ordering {
    a.rank.cmp(&b.rank).then_with(|| a.key.cmp(&b.key))
}

#[derive(Clone)]
struct PathIdentity {
    token: String,
    choice: IdentityChoice,
}

struct CgroupEntry {
    path: String,
    current: u64,
    swap: u64,
    anon: u64,
    file: u64,
    kernel: u64,
    identity: AppIdentity,
}

#[derive(Clone, Default)]
struct UnitMeta {
    source_path: Option<String>,
}

struct IdentityResolver {
    docker_names: HashMap<String, String>,
    unit_roots: Vec<PathBuf>,
    unit_cache: HashMap<String, Option<UnitMeta>>,
    desktop_cache: HashMap<PathBuf, Option<String>>,
    dir_cache: HashMap<PathBuf, bool>,
}

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
        }
    }

    fn find(&mut self, index: usize) -> usize {
        if self.parent[index] != index {
            self.parent[index] = self.find(self.parent[index]);
        }
        self.parent[index]
    }

    fn union(&mut self, a: usize, b: usize) {
        let root_a = self.find(a);
        let root_b = self.find(b);
        if root_a != root_b {
            self.parent[root_b] = root_a;
        }
    }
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
    let mut resolver = IdentityResolver::new(docker_names);
    let leaf_paths = collect_leaf_cgroups(Path::new(CGROUP_ROOT));

    let mut entries: Vec<CgroupEntry> = Vec::new();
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
        let identity = if opts.by_cgroup {
            resolver.raw_cgroup_identity(&cg_path)
        } else {
            resolver.resolve_cgroup(&cg_path, procs)
        };
        entries.push(CgroupEntry {
            path: cg_path,
            current,
            swap,
            anon,
            file,
            kernel,
            identity,
        });

        leaf_ram_total += current;
        cgroup_swap_total += swap;
    }

    let mut gpu_by_cgroup: HashMap<String, u64> = HashMap::new();
    if opts.gpu {
        for (cg_path, bytes) in collect_gpu_clients(&snapshot) {
            *gpu_by_cgroup.entry(cg_path).or_default() += bytes;
        }
    }

    if !gpu_by_cgroup.is_empty() {
        let existing: HashSet<String> = entries.iter().map(|e| e.path.clone()).collect();
        let mut extra: Vec<String> = gpu_by_cgroup
            .keys()
            .filter(|path| !existing.contains(*path))
            .cloned()
            .collect();
        extra.sort();
        for cg_path in extra {
            let procs = snapshot
                .by_cgroup
                .get(&cg_path)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let identity = if opts.by_cgroup {
                resolver.raw_cgroup_identity(&cg_path)
            } else {
                resolver.resolve_cgroup(&cg_path, procs)
            };
            entries.push(CgroupEntry {
                path: cg_path,
                current: 0,
                swap: 0,
                anon: 0,
                file: 0,
                kernel: 0,
                identity,
            });
        }
    }

    let mut union_find = UnionFind::new(entries.len());
    if !opts.by_cgroup {
        let mut token_owner: HashMap<String, usize> = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            for token in &entry.identity.tokens {
                if let Some(previous) = token_owner.get(token) {
                    union_find.union(index, *previous);
                } else {
                    token_owner.insert(token.clone(), index);
                }
            }
        }
    }

    let mut root_choice: HashMap<usize, IdentityChoice> = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        let root = union_find.find(index);
        let candidate = entry.identity.best();
        match root_choice.get(&root) {
            Some(current) if identity_cmp(candidate, current).is_ge() => {}
            _ => {
                root_choice.insert(root, candidate.clone());
            }
        }
    }

    let mut root_rows: HashMap<usize, AppRow> = HashMap::new();
    let mut gpu_attributed_total = 0u64;
    for (index, entry) in entries.into_iter().enumerate() {
        let root = union_find.find(index);
        let choice = root_choice
            .get(&root)
            .cloned()
            .ok_or_else(|| "missing grouped application identity".to_string())?;
        let app = root_rows
            .entry(root)
            .or_insert_with(|| AppRow::new(choice.key, choice.label));
        app.ram += entry.current;
        app.anon += entry.anon;
        app.cache += entry.file;
        app.kernel += entry.kernel;
        app.swap += entry.swap;
        app.cgroups += 1;
        if let Some(&bytes) = gpu_by_cgroup.get(&entry.path) {
            app.gpu += bytes;
            gpu_attributed_total += bytes;
        }
    }

    let (zram_physical_total, _zram_logical_original) = read_zram_stats();
    let swap_used = info.swap_total.saturating_sub(info.swap_free);
    let zram_factor = if swap_used > 0 {
        zram_physical_total as f64 / swap_used as f64
    } else {
        0.0
    };

    let mut rows: Vec<AppRow> = root_rows.into_values().collect();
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
        let flatpak_id = read_flatpak_id(&proc_dir);

        snapshot.pid_cgroup.insert(pid, cg_path.clone());
        snapshot
            .by_cgroup
            .entry(cg_path)
            .or_default()
            .push(ProcInfo {
                comm,
                exe,
                rss,
                flatpak_id,
            });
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

fn read_flatpak_id(proc_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(proc_dir.join("root/.flatpak-info")).ok()?;
    let mut in_application = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_application = line == "[Application]";
            continue;
        }
        if !in_application {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "name" {
            let id = value.trim();
            if is_ascii_identifier(id) {
                return Some(id.to_string());
            }
        }
    }
    None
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

impl IdentityResolver {
    fn new(docker_names: HashMap<String, String>) -> Self {
        Self {
            docker_names,
            unit_roots: collect_unit_roots(),
            unit_cache: HashMap::new(),
            desktop_cache: HashMap::new(),
            dir_cache: HashMap::new(),
        }
    }

    fn raw_cgroup_identity(&self, cg_path: &str) -> AppIdentity {
        AppIdentity {
            tokens: Vec::new(),
            choices: vec![IdentityChoice {
                rank: 0,
                key: format!("cgroup:{cg_path}"),
                label: cg_path.to_string(),
            }],
        }
    }

    fn resolve_cgroup(&mut self, cg_path: &str, procs: &[ProcInfo]) -> AppIdentity {
        if let Some(id) = docker_id_from_path(cg_path) {
            let short = &id[..id.len().min(12)];
            let name = lookup_docker_name(&self.docker_names, &id).and_then(clean_ascii_label);
            let (key, label) = if let Some(name) = name {
                (format!("container:{}", slugify(&name)), name)
            } else {
                (
                    format!("container:{}", short.to_ascii_lowercase()),
                    format!("container {short}"),
                )
            };
            return AppIdentity {
                tokens: vec![format!("container:{}", id.to_ascii_lowercase())],
                choices: vec![IdentityChoice {
                    rank: 0,
                    key,
                    label,
                }],
            };
        }

        let mut tokens = Vec::new();
        let mut choices = Vec::new();

        for raw_unit in cgroup_identity_units(cg_path) {
            if let Some(meta) = self.unit_meta(&raw_unit) {
                if let Some(source_path) = meta.source_path {
                    if let Some(desktop_id) = desktop_id_from_path(&source_path) {
                        let token = format!("desktop:{}", desktop_id.to_ascii_lowercase());
                        if !tokens.contains(&token) {
                            tokens.push(token.clone());
                        }
                        let label = self.desktop_label(&source_path, &desktop_id);
                        choices.push(IdentityChoice {
                            rank: 2,
                            key: token,
                            label,
                        });
                    }
                }
            }

            if let Some(base) = normalized_unit_base(&raw_unit) {
                if let Some(slug) = ascii_slug(&base) {
                    let token = format!("unit:{slug}");
                    if !tokens.contains(&token) {
                        tokens.push(token.clone());
                    }
                    choices.push(IdentityChoice {
                        rank: 4,
                        key: token,
                        label: humanize_identifier(&base),
                    });
                }
            }
        }

        if let Some(path_identity) = self.dominant_path_identity(procs) {
            if !tokens.contains(&path_identity.token) {
                tokens.push(path_identity.token.clone());
            }
            choices.push(path_identity.choice);
        }

        if choices.is_empty() {
            let (rank, label) = if procs.is_empty() {
                (
                    9,
                    cgroup_fallback_label(cg_path)
                        .unwrap_or_else(|| "unattributed cgroup".to_string()),
                )
            } else {
                (5, fallback_process_label(procs))
            };
            choices.push(IdentityChoice {
                rank,
                key: format!("cgroup:{cg_path}"),
                label,
            });
        }

        AppIdentity { tokens, choices }
    }

    fn unit_meta(&mut self, raw_unit: &str) -> Option<UnitMeta> {
        if let Some(cached) = self.unit_cache.get(raw_unit) {
            return cached.clone();
        }

        let mut found = None;
        for root in &self.unit_roots {
            let path = root.join(raw_unit);
            if path.is_file() {
                found = Some(parse_unit_meta(&path));
                break;
            }
        }
        self.unit_cache.insert(raw_unit.to_string(), found.clone());
        found
    }

    fn desktop_label(&mut self, source_path: &str, desktop_id: &str) -> String {
        let path = PathBuf::from(source_path);
        if let Some(cached) = self.desktop_cache.get(&path) {
            return cached
                .clone()
                .unwrap_or_else(|| humanize_identifier(desktop_id));
        }

        let name = fs::read_to_string(&path)
            .ok()
            .and_then(|text| parse_desktop_name(&text));
        self.desktop_cache.insert(path, name.clone());
        name.unwrap_or_else(|| humanize_identifier(desktop_id))
    }

    fn dominant_path_identity(&mut self, procs: &[ProcInfo]) -> Option<PathIdentity> {
        let mut weights: BTreeMap<String, (u64, PathIdentity)> = BTreeMap::new();

        for proc_info in procs {
            let identity = if let Some(flatpak_id) = &proc_info.flatpak_id {
                Some(packaging_identity("flatpak", flatpak_id, 1))
            } else if let Some(exe) = &proc_info.exe {
                self.path_identity_for_exe(exe)
            } else {
                None
            };
            let Some(identity) = identity else {
                continue;
            };
            let weight = proc_info.rss.max(1);
            let entry = weights
                .entry(identity.token.clone())
                .or_insert_with(|| (0, identity.clone()));
            entry.0 = entry.0.saturating_add(weight);
            if identity_cmp(&identity.choice, &entry.1.choice).is_lt() {
                entry.1 = identity;
            }
        }

        weights
            .into_values()
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.token.cmp(&a.1.token)))
            .map(|(_, identity)| identity)
    }

    fn path_identity_for_exe(&mut self, exe: &str) -> Option<PathIdentity> {
        let path = Path::new(exe);

        if let Some(id) = flatpak_id_from_path(path) {
            return Some(packaging_identity("flatpak", &id, 1));
        }
        if let Some(name) = snap_name_from_path(path) {
            return Some(packaging_identity("snap", &name, 1));
        }
        if let Some(root) = appimage_root(path) {
            let label = path
                .file_name()
                .and_then(|s| s.to_str())
                .map(humanize_identifier)
                .unwrap_or_else(|| "AppImage".to_string());
            let token = format!("appimage:{}", root.to_string_lossy());
            return Some(PathIdentity {
                token: token.clone(),
                choice: IdentityChoice {
                    rank: 3,
                    key: token,
                    label,
                },
            });
        }
        if let Some((root, package)) = node_modules_package_root(path) {
            let label = humanize_identifier(&package);
            let token = format!("package:{}", root.to_string_lossy());
            return Some(PathIdentity {
                token: token.clone(),
                choice: IdentityChoice {
                    rank: 3,
                    key: token,
                    label,
                },
            });
        }

        for base in ["/opt", "/usr/lib", "/usr/lib64", "/usr/libexec", "/srv"] {
            if let Some(root) = self.app_root_under(path, Path::new(base)) {
                let label = root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(humanize_identifier)
                    .unwrap_or_else(|| "application".to_string());
                let token = format!("app-root:{}", root.to_string_lossy());
                return Some(PathIdentity {
                    token: token.clone(),
                    choice: IdentityChoice {
                        rank: 3,
                        key: token,
                        label,
                    },
                });
            }
        }

        if let Some(root) = self.local_share_app_root(path) {
            let label = root
                .file_name()
                .and_then(|s| s.to_str())
                .map(humanize_identifier)
                .unwrap_or_else(|| "application".to_string());
            let token = format!("app-root:{}", root.to_string_lossy());
            return Some(PathIdentity {
                token: token.clone(),
                choice: IdentityChoice {
                    rank: 3,
                    key: token,
                    label,
                },
            });
        }

        None
    }

    fn app_root_under(&mut self, path: &Path, base: &Path) -> Option<PathBuf> {
        if !path.starts_with(base) || path == base {
            return None;
        }

        let mut ancestors = Vec::new();
        let mut current = path.parent();
        while let Some(dir) = current {
            if dir == base || !dir.starts_with(base) {
                break;
            }
            ancestors.push(dir.to_path_buf());
            current = dir.parent();
        }
        ancestors.reverse();
        let first = ancestors.first()?;
        let first_rel = first.strip_prefix(base).ok()?;
        let first_component = first_rel.components().next()?.as_os_str();
        if is_generic_runtime_component(&first_component.to_string_lossy()) {
            return None;
        }

        ancestors
            .into_iter()
            .find(|candidate| self.looks_like_app_root(candidate))
    }

    fn local_share_app_root(&mut self, path: &Path) -> Option<PathBuf> {
        let components: Vec<_> = path.components().collect();
        for index in 0..components.len().saturating_sub(2) {
            if components[index].as_os_str() != ".local"
                || components[index + 1].as_os_str() != "share"
            {
                continue;
            }
            let app_name = components[index + 2].as_os_str().to_str()?;
            if is_generic_local_share_dir(app_name) {
                continue;
            }
            let mut root = PathBuf::new();
            for component in &components[..=index + 2] {
                root.push(component.as_os_str());
            }
            if self.looks_like_app_root(&root) {
                return Some(root);
            }
        }
        None
    }

    fn looks_like_app_root(&mut self, dir: &Path) -> bool {
        if let Some(cached) = self.dir_cache.get(dir) {
            return *cached;
        }

        let mut result = false;
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str == "AppRun" || name_str == ".DirIcon" || name_str.ends_with(".desktop")
                {
                    result = true;
                    break;
                }
                if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false)
                    && matches!(
                        name_str.as_ref(),
                        "bin" | "sbin" | "resources" | "share" | "lib" | "lib64" | "plugins"
                    )
                {
                    result = true;
                    break;
                }
                if let Ok(metadata) = entry.metadata() {
                    if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 {
                        result = true;
                        break;
                    }
                }
            }
        }
        self.dir_cache.insert(dir.to_path_buf(), result);
        result
    }
}

fn collect_unit_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(xdg_config) = env::var("XDG_CONFIG_HOME") {
        push_existing_dir(&mut roots, PathBuf::from(xdg_config).join("systemd/user"));
    }
    if let Ok(home) = env::var("HOME") {
        push_existing_dir(&mut roots, PathBuf::from(home).join(".config/systemd/user"));
    }
    if let Ok(entries) = fs::read_dir("/run/user") {
        for entry in entries.flatten() {
            let user_dir = entry.path();
            if !user_dir.is_dir() {
                continue;
            }
            for subdir in [
                "systemd/transient",
                "systemd/generator",
                "systemd/generator.late",
                "systemd/user",
            ] {
                push_existing_dir(&mut roots, user_dir.join(subdir));
            }
        }
    }
    for path in [
        "/run/systemd/transient",
        "/run/systemd/system",
        "/run/systemd/generator",
        "/run/systemd/generator.late",
        "/etc/systemd/user",
        "/etc/systemd/system",
        "/usr/lib/systemd/user",
        "/usr/lib/systemd/system",
    ] {
        push_existing_dir(&mut roots, PathBuf::from(path));
    }
    roots
}

fn push_existing_dir(roots: &mut Vec<PathBuf>, path: PathBuf) {
    if path.is_dir() && !roots.contains(&path) {
        roots.push(path);
    }
}

fn cgroup_identity_units(cg_path: &str) -> Vec<String> {
    let components: Vec<&str> = cg_path.split('/').filter(|s| !s.is_empty()).collect();
    let mut units = Vec::new();
    for component in components.iter().rev() {
        let decoded = decode_systemd(component);
        let lower = decoded.to_ascii_lowercase();
        if !(lower.ends_with(".service") || lower.ends_with(".scope") || lower.ends_with(".socket"))
        {
            continue;
        }
        if matches!(lower.as_str(), "main.scope" | "init.scope") {
            continue;
        }

        let is_app = lower.starts_with("app-");
        if units.is_empty() {
            units.push((*component).to_string());
            if is_app {
                break;
            }
        } else if is_app {
            if normalized_unit_base(component).is_some() {
                units.push((*component).to_string());
            }
            break;
        }
    }
    units
}

fn parse_unit_meta(path: &Path) -> UnitMeta {
    let mut meta = UnitMeta::default();
    let Ok(text) = fs::read_to_string(path) else {
        return meta;
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("SourcePath=") {
            let value = value.trim().trim_matches('"');
            if !value.is_empty() {
                meta.source_path = Some(value.to_string());
            }
        }
    }
    meta
}

fn normalized_unit_base(raw_unit: &str) -> Option<String> {
    let mut base = decode_systemd(raw_unit);
    for suffix in [".service", ".scope", ".socket", ".target", ".mount"] {
        if base.ends_with(suffix) {
            base.truncate(base.len() - suffix.len());
        }
    }

    let is_app = base.starts_with("app-");
    if is_app {
        base = base["app-".len()..].to_string();
    }
    if let Some(index) = base.find('@') {
        base.truncate(index);
    }
    if let Some(stripped) = strip_hex_instance_suffix(&base) {
        base = stripped.to_string();
    }
    if let Some(stripped) = strip_numeric_suffix(&base) {
        base = stripped.to_string();
    }
    let base = base
        .trim_matches(|ch: char| !ch.is_ascii_alphanumeric())
        .to_string();
    if base.is_empty() || slugify(&base) == "unknown" {
        return None;
    }
    if is_app && is_generic_app_unit_base(&base) {
        return None;
    }
    if matches!(
        base.to_ascii_lowercase().as_str(),
        "main" | "init" | "user" | "system" | "session" | "app" | "apps" | "background"
    ) {
        return None;
    }
    Some(base)
}

fn strip_hex_instance_suffix(value: &str) -> Option<&str> {
    let index = value.rfind('.')?;
    let suffix = &value[index + 1..];
    if suffix.len() >= 12 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let prefix = &value[..index];
        if prefix.contains('.') {
            return Some(prefix);
        }
    }
    None
}

fn is_generic_app_unit_base(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "org.chromium.chromium" | "chromium" | "electron" | "electron-scoped" | "main" | "init"
    ) || lower.starts_with("run-")
}

fn desktop_id_from_path(source_path: &str) -> Option<String> {
    let path = Path::new(source_path);
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("desktop"))
        .unwrap_or(false)
    {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    if is_ascii_identifier(stem) {
        Some(stem.to_string())
    } else {
        None
    }
}

fn parse_desktop_name(text: &str) -> Option<String> {
    let mut section = String::new();
    let mut name_en_us = None;
    let mut name_en = None;
    let mut name_default = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].to_string();
            continue;
        }
        if section != "Desktop Entry" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let Some(label) = clean_ascii_label(value) else {
            continue;
        };
        match key.trim() {
            "Name[en_US]" => name_en_us = Some(label),
            "Name[en]" => name_en = Some(label),
            "Name" => name_default = Some(label),
            _ => {}
        }
    }

    name_en_us.or(name_en).or(name_default)
}

fn clean_ascii_label(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || !trimmed.chars().any(|ch| ch.is_ascii_alphanumeric())
        || !trimmed.chars().all(|ch| (' '..='~').contains(&ch))
    {
        return None;
    }
    Some(trimmed.chars().take(80).collect())
}

fn cgroup_fallback_label(cg_path: &str) -> Option<String> {
    let leaf = cg_path.rsplit('/').find(|part| !part.is_empty())?;
    let decoded = decode_systemd(leaf);
    let mut base = decoded.as_str();
    for suffix in [
        ".service", ".scope", ".socket", ".slice", ".mount", ".target", ".swap",
    ] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            base = stripped;
            break;
        }
    }
    if let Some(stripped) = base.strip_prefix("app-") {
        base = stripped;
    }
    let lower = base.to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with("user@")
        || lower.starts_with("user-")
        || matches!(
            lower.as_str(),
            "main" | "init" | "user" | "system" | "session" | "app" | "apps" | "background"
        )
    {
        return None;
    }
    let label = humanize_identifier(base);
    if label == "Unknown" {
        None
    } else {
        Some(label)
    }
}

fn is_ascii_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '@'))
        && value.chars().any(|ch| ch.is_ascii_alphanumeric())
}

fn ascii_slug(value: &str) -> Option<String> {
    let slug = slugify(value);
    if slug == "unknown" {
        None
    } else {
        Some(slug)
    }
}

fn humanize_identifier(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
        .collect();
    let trimmed = cleaned.trim_matches(|ch: char| !ch.is_ascii_alphanumeric());
    if trimmed.is_empty() {
        return "Unknown".to_string();
    }

    let parts: Vec<&str> = trimmed.split('.').filter(|part| !part.is_empty()).collect();
    let mut base = trimmed;
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        if is_generic_identifier_segment(last) {
            let previous = parts[parts.len() - 2];
            if previous.len() >= 3 && !is_generic_identifier_segment(previous) {
                base = previous;
            }
        } else if last.len() >= 3 {
            base = last;
        }
    }

    let words: Vec<String> = base
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(capitalize_word)
        .collect();
    if words.is_empty() {
        "Unknown".to_string()
    } else {
        words.join(" ")
    }
}

fn is_generic_identifier_segment(segment: &str) -> bool {
    matches!(
        segment.to_ascii_lowercase().as_str(),
        "app"
            | "apps"
            | "client"
            | "desktop"
            | "host"
            | "server"
            | "service"
            | "launcher"
            | "runtime"
            | "helper"
            | "agent"
            | "bin"
            | "electron"
    )
}

fn capitalize_word(word: &str) -> String {
    if word.chars().any(|ch| ch.is_ascii_uppercase()) {
        return word.to_string();
    }
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn packaging_identity(kind: &str, id: &str, rank: u8) -> PathIdentity {
    let lower = id.to_ascii_lowercase();
    let token = format!("{kind}:{lower}");
    PathIdentity {
        token: token.clone(),
        choice: IdentityChoice {
            rank,
            key: token,
            label: humanize_identifier(id),
        },
    }
}

fn flatpak_id_from_path(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let parts: Vec<&str> = text.split('/').filter(|part| !part.is_empty()).collect();
    for window in parts.windows(3) {
        if window[0] == "flatpak" && window[1] == "app" && is_ascii_identifier(window[2]) {
            return Some(window[2].to_string());
        }
    }
    None
}

fn snap_name_from_path(path: &Path) -> Option<String> {
    let text = path.to_string_lossy();
    let mut parts = text.split('/').filter(|part| !part.is_empty());
    if parts.next()? != "snap" {
        return None;
    }
    let name = parts.next()?;
    if is_ascii_identifier(name) {
        Some(name.to_string())
    } else {
        None
    }
}

fn appimage_root(path: &Path) -> Option<PathBuf> {
    let text = path.to_string_lossy();
    let parts: Vec<&str> = text.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() >= 3 && parts[0] == "tmp" && parts[1].starts_with(".mount_") {
        return Some(PathBuf::from(format!("/tmp/{}", parts[1])));
    }
    None
}

fn node_modules_package_root(path: &Path) -> Option<(PathBuf, String)> {
    let mut current = path.parent();
    while let Some(dir) = current {
        if dir.file_name().and_then(|name| name.to_str()) == Some("node_modules") {
            let relative = path.strip_prefix(dir).ok()?;
            let parts: Vec<String> = relative
                .components()
                .filter_map(|component| component.as_os_str().to_str().map(str::to_string))
                .collect();
            if let Some(first) = parts.first() {
                if !first.starts_with('.') {
                    if first.starts_with('@') {
                        if let Some(second) = parts.get(1) {
                            if is_ascii_identifier(first) && is_ascii_identifier(second) {
                                let package = format!("{first}/{second}");
                                let root = dir.join(first).join(second);
                                return Some((root, package));
                            }
                        }
                    } else if is_ascii_identifier(first) {
                        return Some((dir.join(first), first.clone()));
                    }
                }
            }
        }
        current = dir.parent();
    }
    None
}

fn is_generic_runtime_component(component: &str) -> bool {
    let lower = component.to_ascii_lowercase();
    lower.contains("linux-gnu")
        || lower.starts_with("x86_64")
        || lower.starts_with("aarch64")
        || lower.starts_with("i386")
        || lower.starts_with("python")
        || lower.starts_with("perl")
        || lower.starts_with("ruby")
        || lower.starts_with("lua")
        || lower.starts_with("node")
        || lower.starts_with("qt")
        || lower.starts_with("gtk-")
        || lower.starts_with("gdk-")
        || lower.starts_with("girepository")
        || lower.starts_with("pipewire")
        || lower.starts_with("pulse")
        || lower.starts_with("alsa")
        || lower.starts_with("rust")
        || lower.starts_with("llvm")
        || lower.starts_with("gcc")
        || matches!(
            lower.as_str(),
            "jvm"
                | "cmake"
                | "pkgconfig"
                | "systemd"
                | "udev"
                | "dbus-1.0"
                | "ossl-modules"
                | "krb5"
                | "audit"
                | "security"
                | "firmware"
                | "locale"
                | "terminfo"
                | "electron"
        )
}

fn is_generic_local_share_dir(component: &str) -> bool {
    matches!(
        component.to_ascii_lowercase().as_str(),
        "applications"
            | "icons"
            | "themes"
            | "trash"
            | "flatpak"
            | "containers"
            | "fonts"
            | "mime"
            | "recently-used.xbel"
            | "pnpm"
            | "uv"
            | "pipx"
            | "virtualenvs"
            | "npm"
            | "go"
            | "cargo"
            | "rustup"
    )
}

fn fallback_process_label(procs: &[ProcInfo]) -> String {
    if let Some(proc_info) = procs.iter().max_by(|a, b| {
        a.rss
            .cmp(&b.rss)
            .then_with(|| a.comm.len().cmp(&b.comm.len()))
    }) {
        if let Some(exe) = &proc_info.exe {
            if let Some(name) = Path::new(exe).file_name().and_then(|s| s.to_str()) {
                let label = humanize_identifier(name);
                if label != "Unknown" {
                    return label;
                }
            }
        }
        if let Some(label) = clean_ascii_label(&proc_info.comm) {
            let label = humanize_identifier(&label);
            if label != "Unknown" {
                return label;
            }
        }
    }
    "unattributed cgroup".to_string()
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

    #[test]
    fn parses_preferred_english_desktop_name() {
        let text = "\
[Desktop Entry]
Name=微信
Name[en]=WeChat
Name[en_US]=WeChat Desktop
";
        assert_eq!(parse_desktop_name(text), Some("WeChat Desktop".to_string()));
    }

    #[test]
    fn cleans_ascii_labels_only() {
        assert_eq!(clean_ascii_label("  Telegram  "), Some("Telegram".into()));
        assert_eq!(clean_ascii_label("微信"), None);
        assert_eq!(clean_ascii_label("   "), None);
    }

    #[test]
    fn recognizes_packaging_paths() {
        assert_eq!(
            flatpak_id_from_path(Path::new(
                "/var/lib/flatpak/app/org.mozilla.firefox/current/active/files/lib/firefox/firefox"
            )),
            Some("org.mozilla.firefox".to_string())
        );
        assert_eq!(
            snap_name_from_path(Path::new("/snap/firefox/1234/usr/lib/firefox/firefox")),
            Some("firefox".to_string())
        );
        assert_eq!(
            appimage_root(Path::new("/tmp/.mount_FirefoxAbc/usr/bin/firefox")),
            Some(PathBuf::from("/tmp/.mount_FirefoxAbc"))
        );
    }

    #[test]
    fn extracts_scoped_node_package() {
        let (root, package) = node_modules_package_root(Path::new(
            "/home/user/app/node_modules/@scope/pkg/dist/index.js",
        ))
        .expect("package root");
        assert_eq!(
            root,
            PathBuf::from("/home/user/app/node_modules/@scope/pkg")
        );
        assert_eq!(package, "@scope/pkg");
    }

    #[test]
    fn normalizes_app_and_instance_units() {
        assert_eq!(
            normalized_unit_base("app-org.kde.dolphin-757070.scope"),
            Some("org.kde.dolphin".to_string())
        );
        assert_eq!(
            normalized_unit_base("com.tarocub.host.dff923252ba9f62b4429.service"),
            Some("com.tarocub.host".to_string())
        );
        assert_eq!(
            normalized_unit_base("app-org.chromium.chromium-12345.scope"),
            None
        );
    }

    #[test]
    fn includes_parent_app_unit_for_nested_scope() {
        let units = cgroup_identity_units(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/\
             app-org.kde.dolphin-1027889.scope/tab(1027906).scope",
        );
        assert_eq!(
            units,
            vec![
                "tab(1027906).scope".to_string(),
                "app-org.kde.dolphin-1027889.scope".to_string()
            ]
        );
    }

    #[test]
    fn humanizes_identifiers_without_app_hardcoding() {
        assert_eq!(humanize_identifier("com.tarocub.host"), "Tarocub");
        assert_eq!(humanize_identifier("org.kde.dolphin"), "Dolphin");
        assert_eq!(humanize_identifier("com.mitchellh.ghostty"), "Ghostty");
        assert_eq!(
            humanize_identifier("plasma-kwin_wayland"),
            "Plasma Kwin Wayland"
        );
    }

    #[test]
    fn falls_back_to_readable_cgroup_leaf() {
        assert_eq!(
            cgroup_fallback_label("/dev-hugepages.mount"),
            Some("Dev Hugepages".to_string())
        );
        assert_eq!(cgroup_fallback_label("/init.scope"), None);
    }
}

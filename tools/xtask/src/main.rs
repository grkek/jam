//! Build, image, run, test automation for JAM.
//!
//! This tool builds Genesis before the kernel, supplies its ELF path, collects
//! board images, manages firmware checkouts, and launches QEMU. Cargo build
//! scripts only configure compilation; they never invoke this tool or Cargo.

mod entropy;
#[cfg(unix)]
mod scale;

use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

/// Rust target the kernel and every actor are built for.
const TARGET_TRIPLE: &str = "aarch64-unknown-none-softfloat";
/// Cargo feature of the kernel crate that selects the Raspberry Pi 4 platform.
const RASPBERRY_PI_4_FEATURE: &str = "raspberry-pi-4";
/// Cargo feature that enables the SWIM membership used by the scale cluster.
const SWIM_FEATURE: &str = "swim";
/// A `kernel8.img` larger than this means the linker script's load addresses are wrong.
const MAXIMUM_IMAGE_BYTE_COUNT: u64 = 32 * 1024 * 1024;
/// Repository containing Raspberry Pi boot firmware and device trees.
const FIRMWARE_REPOSITORY: &str = "https://github.com/raspberrypi/firmware";

/// Firmware files the Raspberry Pi 4 needs on its SD card, relative to the firmware directory.
const FIRMWARE_FILES: [&str; 4] = [
    "start4.elf",
    "fixup4.dat",
    "bcm2711-rpi-4-b.dtb",
    "overlays/disable-bt.dtbo",
];
/// Device tree the QEMU `raspi4b` machine is given.
const RASPBERRY_PI_4_DEVICE_TREE: &str = "bcm2711-rpi-4-b.dtb";

/// Firmware configuration. The kernel depends on every line, so all are written out.
const RASPBERRY_PI_4_CONFIG: &str = "\
arm_64bit=1
kernel=kernel8.img
arm_peri_high=0
enable_gic=1
enable_uart=1
init_uart_clock=48000000
dtoverlay=disable-bt
";

/// Arguments for `qemu-system-aarch64` on the `virt` machine, before the kernel path.
const VIRTUAL_ARGUMENTS: [&str; 9] = [
    "-machine",
    "virt,gic-version=2",
    "-cpu",
    "cortex-a72",
    "-smp",
    "8",
    "-m",
    "1024M",
    "-nographic",
];

/// A board JAM can be built for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Board {
    /// QEMU's AArch64 `virt` machine.
    Virtual,
    /// Raspberry Pi 4 Model B.
    RaspberryPi4,
}

impl Board {
    /// Every supported board, in build order.
    const ALL: [Board; 2] = [Board::Virtual, Board::RaspberryPi4];

    /// Name used on the command line and for the output directory.
    fn name(self) -> &'static str {
        match self {
            Board::Virtual => "virtual",
            Board::RaspberryPi4 => "raspberry-pi-4",
        }
    }

    /// Looks a board up by its command-line name.
    fn from_name(name: &str) -> Option<Board> {
        Board::ALL.into_iter().find(|board| board.name() == name)
    }

    /// Kernel Cargo features this board needs.
    fn features(self) -> &'static [&'static str] {
        match self {
            Board::Virtual => &[],
            Board::RaspberryPi4 => &[RASPBERRY_PI_4_FEATURE],
        }
    }
}

/// Options shared by the commands.
#[derive(Clone, Default)]
struct Options {
    /// Keep concurrent audits from replacing one another's kernel or boot image.
    audit_directory: Option<PathBuf>,
    /// Build with the release profile instead of the dev profile.
    release: bool,
    /// Build only this board; `None` means the command's default.
    board: Option<Board>,
    /// Build with SWIM membership, as the scale cluster needs.
    swim: bool,
    /// Number of networked QEMU `virt` instances to launch for `run --board virtual`.
    scale: Option<usize>,
    /// Stop a `--scale` cluster run after this many seconds.
    duration: Option<std::time::Duration>,
    /// 1-based node index whose L2 Ethernet link should be unplugged.
    pull_node: Option<usize>,
    /// Seconds after provisioning to unplug `--pull-node`.
    pull_after: Option<std::time::Duration>,
}

impl Options {
    fn cargo_target(&self, root: &Path) -> PathBuf {
        self.audit_directory
            .as_ref()
            .map_or_else(|| root.join("target"), |path| path.join("cargo"))
    }

    /// Name of the profile directory under `target/<triple>/`.
    fn profile_directory(&self) -> &'static str {
        if self.release { "release" } else { "debug" }
    }

    /// Kernel Cargo features for `board`, plus those of the selected suite.
    fn kernel_features(&self, board: Board) -> Vec<&'static str> {
        let mut features = board.features().to_vec();
        if self.swim {
            features.push(SWIM_FEATURE);
        }
        features
    }
}

/// Parses `--release`, `--board <name>`, and `--scale <N>`.
fn parse_options(arguments: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut remaining = arguments.iter();
    while let Some(argument) = remaining.next() {
        match argument.as_str() {
            "--duration" => {
                let seconds = remaining
                    .next()
                    .ok_or("--duration needs a number of seconds")?
                    .parse::<u64>()
                    .map_err(|_| "invalid duration in seconds")?;
                if seconds == 0 {
                    return Err("--duration expects at least 1 second".into());
                }
                options.duration = Some(std::time::Duration::from_secs(seconds));
            }
            "--release" => options.release = true,
            "--scale" => {
                let count = remaining
                    .next()
                    .ok_or("--scale needs a node count")?
                    .parse::<usize>()
                    .map_err(|_| "invalid scale count")?;
                if count == 0 || count > distribution::swim::COUNT {
                    return Err(format!(
                        "--scale expects 1 through {}",
                        distribution::swim::COUNT
                    ));
                }
                options.scale = Some(count);
            }
            "--pull-node" => {
                let node = remaining
                    .next()
                    .ok_or("--pull-node needs a 1-based node number")?
                    .parse::<usize>()
                    .map_err(|_| "invalid node number")?;
                if node == 0 || node > distribution::swim::COUNT {
                    return Err(format!(
                        "--pull-node expects 1 through {}",
                        distribution::swim::COUNT
                    ));
                }
                options.pull_node = Some(node);
            }
            "--pull-after" => {
                let seconds = remaining
                    .next()
                    .ok_or("--pull-after needs a number of seconds")?
                    .parse::<u64>()
                    .map_err(|_| "invalid --pull-after value in seconds")?;
                options.pull_after = Some(std::time::Duration::from_secs(seconds));
            }
            "--board" => {
                let name = remaining.next().ok_or("--board needs a board name")?;
                options.board =
                    Some(Board::from_name(name).ok_or_else(|| format!("unknown board `{name}`"))?);
            }
            other => return Err(format!("unknown option `{other}`")),
        }
    }
    Ok(options)
}

/// Repository root, two levels above `tools/xtask`.
fn root_directory() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|error| format!("cannot locate the workspace root: {error}"))
}

/// Cargo executable supplied by Cargo itself, or the executable on `PATH`.
fn cargo_program() -> OsString {
    env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo"))
}

/// Path of the Genesis ELF produced for the selected build profile.
fn genesis_program_path(root: &Path, options: &Options) -> PathBuf {
    options
        .cargo_target(root)
        .join(TARGET_TRIPLE)
        .join(options.profile_directory())
        .join("genesis")
}

/// Path of the Ping ELF produced for the selected build profile.
fn ping_program_path(root: &Path, options: &Options) -> PathBuf {
    options
        .cargo_target(root)
        .join(TARGET_TRIPLE)
        .join(options.profile_directory())
        .join("ping")
}

/// Runs `command` and turns a failure to start or a nonzero exit into an error.
fn run_checked(command: &mut Command, description: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|error| format!("cannot start {description}: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{description} failed with {status}"))
    }
}

/// A `cargo build` for `package` in the repository root, with the options applied.
fn cargo_build(root: &Path, package: &str, options: &Options, features: &[&str]) -> Command {
    let mut command = Command::new(cargo_program());
    command
        .current_dir(root)
        .args(["build", "--package", package, "--target", TARGET_TRIPLE]);
    // Keep Cargo output consistent with the paths used for image collection.
    command.arg("--target-dir").arg(options.cargo_target(root));
    if package == "kernel" {
        command
            .env("GENESIS_ELF_PATH", genesis_program_path(root, options))
            .env("PING_ELF_PATH", ping_program_path(root, options));
    }
    if options.release {
        command.arg("--release");
    }
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    command
}

/// Finds an `objcopy`: on `PATH` first, then inside the rustup toolchains.
fn find_object_copy() -> Result<PathBuf, String> {
    for name in ["rust-objcopy", "llvm-objcopy"] {
        if Command::new(name)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return Ok(PathBuf::from(name));
        }
    }
    if let Some(home) = env::var_os("HOME") {
        let toolchains = Path::new(&home).join(".rustup/toolchains");
        for toolchain in fs::read_dir(toolchains).into_iter().flatten().flatten() {
            let rustlib = toolchain.path().join("lib/rustlib");
            for host in fs::read_dir(rustlib).into_iter().flatten().flatten() {
                let candidate = host.path().join("bin/llvm-objcopy");
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }
    Err(
        "no objcopy found: run `rustup component add llvm-tools` and \
         `cargo install cargo-binutils`"
            .to_string(),
    )
}

/// Checks that a firmware checkout contains every required boot file.
fn validate_firmware(directory: &Path) -> Result<(), String> {
    for filename in FIRMWARE_FILES {
        let source = directory.join(filename);
        if !source.is_file() {
            return Err(format!(
                "required firmware file is missing: {}",
                source.display()
            ));
        }
    }
    Ok(())
}

/// Returns the board's firmware boot directory, cloning it on first use.
///
/// The checkout lives under `target/<board>/firmware`. Existing checkouts
/// are validated and reused without fetching updates. New checkouts are
/// staged separately so a failed download cannot become the cached firmware.
fn firmware_directory(output: &Path) -> Result<PathBuf, String> {
    let checkout_directory = output.join("firmware");
    let boot_directory = checkout_directory.join("boot");

    if checkout_directory.exists() {
        validate_firmware(&boot_directory)?;
        return Ok(boot_directory);
    }

    let staging_directory = output.join(format!("firmware-download-{}", std::process::id()));

    fs::create_dir(&staging_directory).map_err(|error| {
        format!(
            "cannot create firmware staging directory {}: {error}",
            staging_directory.display()
        )
    })?;

    println!(
        "xtask: cloning firmware into {}",
        checkout_directory.display()
    );

    let result = run_checked(
        Command::new("git")
            .args(["clone", "--depth", "1", "--single-branch"])
            .arg(FIRMWARE_REPOSITORY)
            .arg(&staging_directory),
        "cloning Raspberry Pi firmware",
    )
    .and_then(|()| validate_firmware(&staging_directory.join("boot")))
    .and_then(|()| {
        fs::rename(&staging_directory, &checkout_directory).map_err(|error| {
            format!(
                "cannot move firmware into {}: {error}",
                checkout_directory.display()
            )
        })
    });

    if let Err(error) = result {
        if staging_directory.exists() {
            fs::remove_dir_all(&staging_directory).map_err(|cleanup_error| {
                format!(
                    "{error}; cannot remove {}: {cleanup_error}",
                    staging_directory.display()
                )
            })?;
        }
        // Another suite may have installed the shared checkout while we cloned.
        if validate_firmware(&boot_directory).is_err() {
            return Err(error);
        }
    }

    Ok(boot_directory)
}

/// Copies the required firmware files beside the board's kernel image.
///
/// Firmware is downloaded on first use and reused on subsequent builds.
/// Missing firmware or a failed download makes the build fail.
fn copy_firmware(output: &Path, board_directory: &Path) -> Result<(), String> {
    let directory = firmware_directory(board_directory)?;

    for filename in FIRMWARE_FILES {
        let source = directory.join(filename);
        let destination = output.join(filename);

        if let Some(parent_directory) = destination.parent() {
            fs::create_dir_all(parent_directory)
                .map_err(|error| format!("{}: {error}", parent_directory.display()))?;
        }

        fs::copy(&source, &destination).map_err(|error| {
            format!(
                "cannot copy {} to {}: {error}",
                source.display(),
                destination.display()
            )
        })?;
    }

    println!("copied firmware files from {}", directory.display());
    Ok(())
}

/// Turns the kernel ELF into `kernel8.img` and writes the files the SD card needs.
fn create_raspberry_pi_4_image(
    kernel_elf: &Path,
    output: &Path,
    board_directory: &Path,
) -> Result<(), String> {
    let image = output.join("kernel8.img");
    run_checked(
        Command::new(find_object_copy()?)
            .arg("--output-target=binary")
            .arg(kernel_elf)
            .arg(&image),
        "objcopy",
    )?;

    let byte_count = fs::metadata(&image)
        .map_err(|error| format!("{}: {error}", image.display()))?
        .len();
    if byte_count > MAXIMUM_IMAGE_BYTE_COUNT {
        return Err(format!(
            "kernel8.img is {byte_count} bytes; check the load addresses in the linker script"
        ));
    }

    fs::write(output.join("config.txt"), RASPBERRY_PI_4_CONFIG)
        .map_err(|error| format!("config.txt: {error}"))?;
    copy_firmware(output, board_directory)?;
    println!("created {} ({byte_count} bytes)", image.display());
    Ok(())
}

/// Builds Genesis and the kernel for `board`, and collects the outputs.
fn build_board(root: &Path, board: Board, options: &Options) -> Result<PathBuf, String> {
    println!("== building for {}", board.name());
    build_genesis(root, options)?;
    build_ping(root, options)?;
    run_checked(
        &mut cargo_build(root, "kernel", options, &options.kernel_features(board)),
        "building the kernel",
    )?;

    let built = options
        .cargo_target(root)
        .join(TARGET_TRIPLE)
        .join(options.profile_directory())
        .join("kernel");
    let board_directory = root.join("target").join(board.name());
    let output = match &options.audit_directory {
        Some(directory) => directory.clone(),
        None if options.swim => board_directory.join("swim"),
        None => board_directory.clone(),
    };
    fs::create_dir_all(&output).map_err(|error| format!("{}: {error}", output.display()))?;
    let kernel_elf = output.join("kernel.elf");
    fs::copy(&built, &kernel_elf)
        .map_err(|error| format!("cannot copy {}: {error}", built.display()))?;

    if board == Board::RaspberryPi4 {
        create_raspberry_pi_4_image(&kernel_elf, &output, &board_directory)?;
    }
    Ok(output)
}

/// Builds Genesis and verifies that the ELF needed by the kernel exists.
fn build_genesis(root: &Path, options: &Options) -> Result<(), String> {
    let features: &[&str] = if options.swim { &[SWIM_FEATURE] } else { &[] };

    run_checked(
        &mut cargo_build(root, "genesis", options, features),
        "building Genesis",
    )?;

    let genesis_program = genesis_program_path(root, options);
    if !genesis_program.is_file() {
        return Err(format!(
            "Genesis build did not produce {}",
            genesis_program.display()
        ));
    }

    Ok(())
}

/// Builds the Ping ELF so the kernel can embed it during compilation.
fn build_ping(root: &Path, options: &Options) -> Result<(), String> {
    run_checked(
        &mut cargo_build(root, "ping", options, &[]),
        "building Ping",
    )?;

    let ping_program = ping_program_path(root, options);
    if !ping_program.is_file() {
        return Err(format!(
            "Ping build did not produce {}",
            ping_program.display()
        ));
    }

    Ok(())
}

/// Builds the selected board, or every board.
fn build(root: &Path, options: &Options) -> Result<(), String> {
    let boards: Vec<Board> = options
        .board
        .map_or(Board::ALL.to_vec(), |board| vec![board]);
    for board in boards {
        let output = build_board(root, board, options)?;
        println!("   output: {}", output.display());
    }
    Ok(())
}

/// Boots the kernel on QEMU `virt`, or a networked cluster with `--scale`.
fn run_virtual(root: &Path, options: &Options) -> Result<(), String> {
    if let Some(count) = options.scale {
        let cluster_options = Options {
            swim: true,
            ..options.clone()
        };
        let output = build_board(root, Board::Virtual, &cluster_options)?;
        #[cfg(unix)]
        return scale::run_cluster(
            root,
            &output,
            count,
            options.duration,
            options.pull_node,
            options.pull_after,
        );
        #[cfg(not(unix))]
        return Err("--scale requires a Unix host".into());
    }
    let output = build_board(root, Board::Virtual, options)?;
    let disk_path = root.join("target/virtual/mule.img");
    if !disk_path.exists() {
        let file = std::fs::File::create(&disk_path).map_err(|error| error.to_string())?;
        file.set_len(16 * 1024 * 1024)
            .map_err(|error| error.to_string())?;
    }
    let drive_argument = format!(
        "file={},format=raw,if=none,id=muledisk",
        disk_path.display()
    );
    println!("xtask: booting on QEMU (press Ctrl-A then X to quit)");
    run_checked(
        Command::new("qemu-system-aarch64")
            .args(VIRTUAL_ARGUMENTS)
            .args([
                "-global",
                "virtio-mmio.force-legacy=false",
                "-drive",
                &drive_argument,
                "-device",
                "virtio-blk-device,drive=muledisk",
            ])
            .arg("-kernel")
            .arg(output.join("kernel.elf")),
        "QEMU",
    )
}

/// Boots the Raspberry Pi 4 image on QEMU `raspi4b`.
fn run_raspberry_pi_4(root: &Path, options: &Options) -> Result<(), String> {
    let output = build_board(root, Board::RaspberryPi4, options)?;
    let device_tree = output.join(RASPBERRY_PI_4_DEVICE_TREE);
    if !device_tree.is_file() {
        return Err(format!(
            "{} is missing after the firmware copy",
            device_tree.display()
        ));
    }
    println!("xtask: booting on QEMU raspi4b (press Ctrl-A then X to quit)");
    run_checked(
        Command::new("qemu-system-aarch64")
            .args(["-M", "raspi4b", "-display", "none"])
            .arg("-kernel")
            .arg(output.join("kernel8.img"))
            .arg("-dtb")
            .arg(&device_tree)
            .args(["-serial", "mon:stdio", "-serial", "null"]),
        "QEMU",
    )
}

/// Runs the workspace's default host-side tests.
fn test(root: &Path, options: &Options) -> Result<(), String> {
    if options.board.is_some() {
        return Err("host tests do not accept --board".to_string());
    }
    let mut command = Command::new(cargo_program());
    command.current_dir(root).args([
        "test",
        "-p",
        "foundation",
        "-p",
        "mule",
        "-p",
        "strand",
        "-p",
        "kernel-host-tests",
    ]);
    if options.release {
        command.arg("--release");
    }
    run_checked(&mut command, "host tests")
}

/// Runs the requested command with parsed options.
fn execute() -> Result<(), String> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let Some((command, remaining)) = arguments.split_first() else {
        print_usage();
        return Ok(());
    };
    let options = parse_options(remaining)?;
    let root = root_directory()?;
    match command.as_str() {
        "build" => build(&root, &options),
        "run" => match options.board.unwrap_or(Board::Virtual) {
            Board::Virtual => run_virtual(&root, &options),
            Board::RaspberryPi4 => run_raspberry_pi_4(&root, &options),
        },
        "run-raspberry-pi-4" => {
            if options.board == Some(Board::Virtual) {
                return Err("run-raspberry-pi-4 cannot use --board virtual".to_string());
            }
            run_raspberry_pi_4(&root, &options)
        }
        "test" => test(&root, &options),
        other => Err(format!("unknown command `{other}`")),
    }
}

/// Prints the command list.
fn print_usage() {
    println!(
        "usage: cargo xtask <command> [--release] [--board virtual|raspberry-pi-4]\n\n\
         commands:\n  \
         build                 build every board (or one with --board)\n  \
         run                   build and boot the selected board (default: virtual)\n  \
         run-raspberry-pi-4    build and boot QEMU Raspberry Pi 4 board\n  \
         test                  run host tests (--release supported)\n  \
         options:\n  \
         --release             use the release profile\n  \
         --board <name>        select virtual or raspberry-pi-4\n  \
         --duration <S>        stop a --scale run after S seconds\n  \
         --pull-node <N>       unplug node N's L2 link during --scale\n  \
         --pull-after <S>      unplug --pull-node S seconds after provisioning"
    );
}

/// Reports command errors and returns the corresponding process status.
fn main() -> ExitCode {
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

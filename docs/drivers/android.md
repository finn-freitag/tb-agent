# android driver

Virtual Android devices with two sub-backends:

- **redroid:** Android in a privileged Docker container.
- **cuttlefish:** Google's official KVM virtual device.

The backend is chosen by the device param `backend`, otherwise the template param `android.backend`, otherwise `default_backend`. An existing device always stays on the backend it was created with.

Status: **redroid tested** (Android 15 `_64only` image on Ubuntu 26.04, kernel 7.0 with binderfs only, i.e. no `/dev/binder` nodes: boot, adb through the gateway, internet, delete). Cuttlefish and the emulator backend are unit tested only (fake `launch_cvd`, fake emulator and SDK repository; no real emulator boot was possible on the development host).

## Config

```yaml
drivers:
  android:
    default_backend: redroid
    redroid:
      enabled: true
      socket: /var/run/docker.sock
      network: tossbox           # created with ICC off (devices can't reach each other)
      image: redroid/redroid:15.0.0_64only-latest   # used if the template has no docker:// image
      data_dir: /var/lib/tb-agent/android/redroid    # per device /data
      host_data_dir: ""
      width: 720
      height: 1280
      dpi: 320
      gpu_mode: guest            # guest (software) | host | auto
      use_memfd: true            # androidboot.use_memfd=true: no ashmem module needed
      adb_auth: true             # ro.adb.secure=1: only the owner's adb keys can connect
    cuttlefish:
      enabled: false
      host_package_dir: /opt/cuttlefish/host   # extracted cvd-host_package.tar.gz
      images_dir: /opt/cuttlefish/images       # extracted aosp_cf_*-img-*.zip
      runtime_dir: /var/lib/tb-agent/android/cuttlefish
      max_instances: 4
      extra_args: []
    emulator:
      enabled: false
      accept_android_sdk_license: false   # true: the agent downloads the emulator and system images
      sdk_root: ""               # default <data_dir>/sdk
      runtime_dir: ""            # default <data_dir>/emulator (per device AVD, logs)
      base_port: 5554            # instance N: console 5554+2(N-1), adb next port, both on 127.0.0.1
      max_instances: 4
      gpu_mode: swiftshader_indirect   # software rendering; "host" uses the host GPU
      width: 1080
      height: 1920
      dpi: 420
      extra_args: []
```

If neither backend is enabled explicitly, redroid is enabled. Only healthy backends are reported in the capabilities' `backends`.

## redroid

- **Host requirements** (from the redroid docs):
  - binder support: `modprobe binder_linux devices="binder,hwbinder,vndbinder"` or binderfs
  - ashmem: not needed, because `use_memfd` is the default here
  - the container runs `--privileged`

  The driver reports itself unhealthy if `/proc/filesystems` has no binder and `/dev/binder` is missing.
  - ashmem: the redroid **16** image still needs it for graphics buffers (SurfaceFlinger aborts with `couldn't create ashmem` / `output buffer not gpu writeable`). Templates mark this with `redroid.requires_ashmem: "true"`; the driver then refuses to create the device unless `/proc/misc` lists `ashmem`. Linux removed ashmem in 5.18, so on current kernels use redroid 15.
- **GPU:** `gpu_mode: guest` renders in software on the CPU (fine for apps, slow for games). `gpu_mode: host` uses the host GPU through `/dev/dri` (the container is privileged, so it sees it); tested with an Intel UHD 730 (Mesa, OpenGL ES 3.2). The mode is fixed when the container is created.
- **Readiness:** `adb` readiness queries `sys.boot_completed` over the adb protocol, so a device whose framework crash-loops never turns ready. With adb authentication, the agent signs the challenge with its own key (`<data_dir>/adbkey`).
- **adb authentication** (`adb_auth`, default on, tested with redroid 15): the container boots with `ro.adb.secure=1`. Before each start, the driver writes `/data/misc/adb/adb_keys` into the device's data directory. It holds the owner's adb keys (**Profile → ADB keys** in the dashboard, the content of `~/.android/adbkey.pub`) plus the agent's key. Other clients are rejected. Keys are copied when the device is created.
- **Container:** name `tb-<id>`, labels `tossbox.device`, `tossbox.driver=android`, `tossbox.android-backend=redroid`.
  - `/data` is bind mounted from `<data_dir>/<id>`.
  - Command line: `androidboot.redroid_width/height/dpi/gpu_mode`, plus `androidboot.use_memfd=true`.
  - Template params `redroid.width`, `redroid.height`, `redroid.dpi` override the config.
  - Memory limit = ram_mb. CPU = vcpus, or the cap % of host cores.
- **Access:** adb on `<container IP>:5555`. redroid has no VNC; use scrcpy over adb.
- **Warning:** `adb root` works on redroid images, and the container is privileged, so whoever has adb access effectively has root on the node. Keep `adb_auth` on. The dashboard also refuses public ADB exposure unless an admin enables **Allow public ADB**. Prefer the `tailscale` or `none` exposure, keep `allowed_sources` tight, and use dedicated nodes for Android if other users get devices.

Backups of redroid devices (`/data` copies) stay on the node: `/data` needs app uids, special files and symlinks that the artifact tar format can't carry, so the android driver doesn't report `backup_artifacts`, `image_capture` or `resize`.

## Emulator (AVD, Google Play images)

The official Android Emulator with `google_apis_playstore` system images (Play Store and Play Services; not rootable), one headless process per device (`-no-window`, no audio).

- **Host requirements:** x86_64 Linux with `/dev/kvm` (Google publishes no Linux arm64 emulator; arm64 template variants are for macOS/Apple silicon nodes), or macOS. The backend only appears in the capabilities if these hold and the emulator is installed or `accept_android_sdk_license` is set.
- **SDK download:** with `accept_android_sdk_license: true` the node's admin accepts the [Android SDK license](https://developer.android.com/studio/terms). The agent then fetches the repository manifests from `dl.google.com` (or `repository`, a mirror), downloads the `emulator` package and the system image named by the template (`url: sdk:system-images;android-35;google_apis_playstore;x86_64`) into `sdk_root`, verifies the SHA-1 from the manifest and unpacks them. The repository must be **https** (the checksums come from the same server, so plain http would authenticate nothing; a mirror needs TLS). Unpacking is confined to the target directory (`os.Root`): archives with symlinks that point out of it, also through chains of links, are rejected. Downloads are done once and shared by all devices; the license acceptance is logged. Without the flag nothing is downloaded and devices need a preinstalled SDK. Each system image is several GB: check the disk.
- **Devices** get an AVD created directly (what `avdmanager` writes: `config.ini` with `hw.cpu.ncore`, `hw.ramSize`, `disk.dataPartition.size`, display size, `PlayStore.enabled`). `ANDROID_AVD_HOME` and `ANDROID_EMULATOR_HOME` are per device under `<runtime_dir>/<id>`, so devices don't share state. Every boot is a cold boot (`-no-snapshot`).
- **Access:** adb on the instance's loopback port, forwarded by the agent core like Cuttlefish; no VNC, use scrcpy over adb. Readiness is `sys.boot_completed` over adb.
- **adb keys:** Play images enforce adb authentication. The emulator hands its guest one key (`$ANDROID_EMULATOR_HOME/adbkey.pub`), and the driver writes the agent's key there, so readiness works. The owner's keys (`adb_authorized_keys`) can **not** be installed this way (the guest accepts only that one key and Play images are not rootable), so users can't connect with their own adb key yet. Use a dashboard-brokered connection or a non-Play template where adb needs no key. This is the main known limitation.
- **Network policy:** `internet` uses the host network (the emulator's NAT; the guest can reach what the host reaches, so use `deploy/host-isolation.sh`). `offline` starts the emulator in its own network namespace (`unshare --net`, loopback brought up), so it has no network at all; the agent reaches adb through a forwarder that dials inside the namespace. Offline needs Linux and the agent running as root; otherwise the policy isn't offered for this backend.
- **Resources:** `-memory`-equivalent `hw.ramSize`, `hw.cpu.ncore` and the data partition size come from the device's resources. GPU sharing isn't supported (software rendering by default).
- **Backups:** a copy of the AVD directory (config and qcow2 overlays), the process group paused (SIGSTOP) during the copy, like a power cut for the guest (qcow2 is crash consistent; host caches are not flushed, guest filesystems replay their journals on the next boot). While paused a `paused` marker file lies in the device directory: an agent that was killed mid-copy resumes the emulator (SIGCONT) when it starts or when the device is ensured again. The overlays reference the SDK's system image, so backups are node-local and no `backup_artifacts` are reported. **Resize:** vCPU/RAM while stopped (`config.ini`); disk and live resize aren't possible. No image capture.
- **Stopping:** SIGTERM to the process group (30 s), then SIGKILL. A device whose emulator exits within 5 s of start (no KVM, broken AVD, port in use) fails with the tail of `<runtime_dir>/<id>/emulator.log`.

## Cuttlefish

- One instance per device, each with its own `HOME` (`<runtime_dir>/<id>`) that symlinks the host package's entries. Instance numbers 1..`max_instances` are allocated and persisted in `<home>/instance`.
- **Launch:** `launch_cvd --daemon --base_instance_num=N --num_instances=1 --system_image_dir=<images> --cpus --memory_mb --report_anonymous_usage_stats=n`, plus:
  - first boot: `--data_policy=always_create --blank_data_image_mb=<storage>`
  - later boots: `--data_policy=use_existing`
  - when the vnc service is enabled: `--start_vnc_server=true`
- **Stop** uses `stop_cvd`.
- **Images:** template image `local:<dir>` (format `dir`) is resolved relative to `images_dir` (absolute paths are allowed). Without one, `images_dir` itself is used. Fetch the images once per node, e.g.:

  ```bash
  cvd fetch --default_build=aosp-android-latest-release/aosp_cf_x86_64_only_phone-userdebug \
    --target_directory=/opt/cuttlefish/images/aosp_cf_x86_64_only_phone
  ```

  The same download provides the host package; point `host_package_dir` at it (it must contain `bin/launch_cvd`). The `android-cuttlefish` template in tb-templates expects `local:aosp_cf_x86_64_only_phone`.
- **Ports:** instance N listens on adb `127.0.0.1:6520+N-1` and VNC `127.0.0.1:6444+N-1`. The driver reports these through `driver.EndpointResolver`, so the agent core forwards the device's public adb/vnc ports straight to them. No loopback aliases are involved, so this works on any host.
- **Running state** is tracked with a `running` marker file. A crashed launcher isn't detected until adb readiness fails.

## Sources (verified 2026-11-22)

- remote-android/redroid-doc `README.md`: image tags (Android 8.1–16, `_64only` variants), `binder_linux` / `ashmem_linux` modules, `--privileged`, `-v ~/data:/data`, port 5555, the `androidboot.*` parameter table
- google/android-cuttlefish `host/commands/start/start_flags.cpp`: `--base_instance_num`, `--num_instances` (`--report_anonymous_usage_stats` is deprecated and ignored); `docs/GettingStarted.md`: adb on `localhost:6520` for instance 1; `--start_vnc_server` and `--blank_data_image_mb` exist in the repo's config and flags sources
- **Not verified this session:** `--daemon`, `--data_policy` values, and the VNC base port 6444. Check them on a real host.

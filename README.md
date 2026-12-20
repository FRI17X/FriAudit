# FriAudit

Windows 终端合规自查 · Rust + GPUI

Work in progress. Local, read-only compliance checks for Windows endpoints.
This project is independent and does not certify compliance with any particular organization.

Build with stable Rust, Windows SDK (including fxc.exe) and Visual Studio C++ Build Tools on Windows x64.

```powershell
cargo build --locked --release
cargo test --locked --release
```


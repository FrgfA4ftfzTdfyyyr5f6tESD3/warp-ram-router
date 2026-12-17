#[cfg(not(windows))]
fn main() {
    eprintln!("warp_injector is a Windows-only tool. Build with --target x86_64-pc-windows-gnu.");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    use std::ffi::{c_void, CString};
    use std::path::Path;

    const PROCESS_ALL_ACCESS: u32 = 0x001F_0FFF;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const PAGE_READWRITE: u32 = 0x04;
    const INFINITE: u32 = 0xFFFF_FFFF;

    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn VirtualAllocEx(
            proc_handle: *mut c_void,
            addr: *mut c_void,
            size: usize,
            alloc_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn WriteProcessMemory(
            proc_handle: *mut c_void,
            base: *mut c_void,
            buf: *const u8,
            size: usize,
            written: *mut usize,
        ) -> i32;
        fn GetModuleHandleA(name: *const u8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
        fn CreateRemoteThread(
            proc_handle: *mut c_void,
            attr: *mut c_void,
            stack: usize,
            start: *mut c_void,
            param: *mut c_void,
            flags: u32,
            tid: *mut u32,
        ) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: warp_injector.exe <PID> [path_to_warp_ram_router.dll]");
        std::process::exit(1);
    }
    let pid: u32 = args[1].parse().expect("PID must be a number");
    let dll_path = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "warp_ram_router.dll".to_string());
    let abs_dll = std::fs::canonicalize(Path::new(&dll_path))
        .unwrap_or_else(|_| Path::new(&dll_path).to_path_buf());
    let c_dll = CString::new(abs_dll.to_string_lossy().as_bytes()).unwrap();
    let bytes = c_dll.as_bytes_with_nul();

    unsafe {
        let h_proc = OpenProcess(PROCESS_ALL_ACCESS, 0, pid);
        assert!(!h_proc.is_null(), "OpenProcess failed (Run as Administrator)");

        let remote_mem = VirtualAllocEx(
            h_proc,
            std::ptr::null_mut(),
            bytes.len(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        assert!(!remote_mem.is_null(), "VirtualAllocEx failed");

        let mut written = 0usize;
        let ok = WriteProcessMemory(h_proc, remote_mem, bytes.as_ptr(), bytes.len(), &mut written);
        assert!(ok != 0, "WriteProcessMemory failed");

        let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        let load_lib = GetProcAddress(k32, b"LoadLibraryA\0".as_ptr());
        assert!(!load_lib.is_null(), "GetProcAddress(LoadLibraryA) failed");

        let h_thread = CreateRemoteThread(
            h_proc,
            std::ptr::null_mut(),
            0,
            load_lib,
            remote_mem,
            0,
            std::ptr::null_mut(),
        );
        assert!(!h_thread.is_null(), "CreateRemoteThread failed");

        WaitForSingleObject(h_thread, INFINITE);
        CloseHandle(h_thread);
        CloseHandle(h_proc);
        println!("Injected {} into PID {}", abs_dll.display(), pid);
    }
}

"""Windows notification icon for the minimized Aegis dashboard."""

def show_icon(root, reopen):
    import ctypes as c
    from ctypes import wintypes as w

    user = c.WinDLL("user32", use_last_error=True)
    shell = c.WinDLL("shell32", use_last_error=True)
    result_type = c.c_ssize_t
    callback_type = c.WINFUNCTYPE(result_type, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

    def bind(dll, name, result, *args):
        fn = getattr(dll, name)
        fn.restype = result
        fn.argtypes = args
        return fn

    class IconData(c.Structure):
        _fields_ = [
            ("size", w.DWORD), ("window", w.HWND), ("id", w.UINT),
            ("flags", w.UINT), ("callback", w.UINT), ("icon", w.HICON),
            ("tip", w.WCHAR * 128), ("state", w.DWORD), ("state_mask", w.DWORD),
            ("info", w.WCHAR * 256), ("version", w.UINT),
            ("info_title", w.WCHAR * 64), ("info_flags", w.DWORD),
            ("guid", c.c_ubyte * 16), ("balloon_icon", w.HICON),
        ]

    parent = bind(user, "GetParent", w.HWND, w.HWND)
    set_proc = bind(user, "SetWindowLongPtrW", c.c_void_p, w.HWND, c.c_int, c.c_void_p)
    forward = bind(user, "CallWindowProcW", result_type, c.c_void_p,
                   w.HWND, w.UINT, w.WPARAM, w.LPARAM)
    load_icon = bind(user, "LoadIconW", w.HICON, w.HINSTANCE, c.c_void_p)
    register = bind(user, "RegisterWindowMessageW", w.UINT, w.LPCWSTR)
    notify = bind(shell, "Shell_NotifyIconW", w.BOOL, w.DWORD, c.POINTER(IconData))
    root.update_idletasks()
    child = root.winfo_id()
    hwnd = parent(child) or child
    message = 0x8001
    taskbar_created = register("TaskbarCreated")
    data = IconData()
    data.size = c.sizeof(data)
    data.window = hwnd
    data.id = 1
    data.flags = 1 | 2 | 4
    data.callback = message
    data.icon = load_icon(None, 32512)
    data.tip = "Aegis 10 · Open dashboard"

    def register_icon():
        if not notify(0, c.byref(data)):
            return False
        data.version = 4
        notify(4, c.byref(data))
        return True

    @callback_type
    def callback(window, msg, wparam, lparam):
        if msg == message:
            if (lparam & 0xffff) in (0x0202, 0x0205, 0x0400, 0x0401, 0x0405):
                root.after_idle(reopen)
            return 0
        if msg == taskbar_created and not register_icon():
            root.after_idle(reopen)
        return forward(previous, window, msg, wparam, lparam)

    previous = set_proc(hwnd, -4, c.cast(callback, c.c_void_p))
    if not previous:
        raise OSError("Could not attach the notification-area icon.")
    if not register_icon():
        set_proc(hwnd, -4, previous)
        raise OSError("Windows did not accept the notification-area icon.")

    def remove():
        notify(2, c.byref(data))
        set_proc(hwnd, -4, previous)
        # Keep the Windows callback alive until it has been unregistered.
        return callback

    def warn(title, message):
        data.flags = 16
        data.info_title = title[:60]
        data.info = message[:250]
        data.info_flags = 2
        try:
            return bool(notify(1, c.byref(data)))
        finally:
            data.flags = 1 | 2 | 4

    remove.warn = warn
    return remove

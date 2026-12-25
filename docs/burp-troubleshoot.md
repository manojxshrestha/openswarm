# Fix: Burp MCP Tool Calls Hang or Return "Request Timed Out" (-32001)

If `burp_send_http1_request()`, `burp_create_repeater_tab()`, or `burp_create_repeater_tab_http2()` hang (then time out with `-32001` or the bridge reports `-32002 timed out`), while `url_encode`, `get_proxy_http_history`, etc. work fine, the cause is usually the **Windows proxy corrupting the JSON-RPC body**.

## Symptoms

- Requests whose `content` contains a real HTTP request (with `Host: <host>`) hang for 30–60s then error.
- After one hung call, **every** subsequent tool call also times out (the SSE session wedges).
- Single-line content with no `Host:` works instantly.
- If the server responds at all, Burp Output shows `400` with `Error handling message ... Unexpected JSON token` and the JSON visibly truncated (e.g. `"content": "Host: localhos...`).

## Root Cause

`burp-proxy.py` (on Windows, port 9872) used to run its `Host:`/`Origin:` rewrite regex over the **entire HTTP request including the JSON-RPC body**. Because the `content` field of request tools embeds the raw request (including `Host:`), the regex matched inside the JSON, corrupting it. Corrupted JSON either 400s immediately or — when the body shrank but `Content-Length` stayed the same — makes the Ktor server wait for bytes that never arrive (the hang), which then wedges the whole SSE session.

## Fix

Update `scripts/burp-proxy.py` so `_rewrite_http()` splits headers from body at `\r\n\r\n` and rewrites **only the header block**, passing the body through byte-exact (already the default since the fix). Then redeploy and restart the proxy with `bash scripts/setup/connect-burp.sh` (it also provisions the shared token and binds the proxy to the WSL interface). For a manual redeploy:

```bash
# From the openswarm repo:
cp scripts/burp-proxy.py /mnt/c/Users/<user>/burp-proxy.py
cp ~/.openswarm/burp-proxy.token /mnt/c/Users/<user>/burp-proxy.token

# On Windows (or via cmd.exe from WSL):
netstat -ano | findstr :9872   # find the LISTENING PID
taskkill /PID <PID> /F
python C:\Users\<user>\burp-proxy.py --bind-host <WSL vEthernet IP>
```

Do not start it with `--bind-host 0.0.0.0`; the proxy refuses non-loopback binds without a token file.

Verify with a request that contains `Host:`:

```bash
# Should return a real HTTP response instantly, not hang
```

## Verification

- `burp_send_http1_request(content="GET / HTTP/1.1\nHost: example.com\n\n", ...)` returns a real response (e.g. `HTTP/2 200 OK`).
- Calls after it still work (session not wedged).
- Check the deployed script on Windows matches the repo (`md5sum /mnt/c/Users/<user>/burp-proxy.py` vs repo copy).

---

# Fix: Burp MCP Port 9876 (or any port) Already in Use

If you encounter an error where the Burp MCP service fails to start because port `9876` is already being used, follow the steps below.

## 1. Open Command Prompt as Administrator

Search for **Command Prompt** in Windows and select **Run as Administrator**.

![cmd](https://github.com/user-attachments/assets/b07257ca-59dd-4993-97ec-bd62a8b6c5c4)

---

## 2. Find the Process Using Port 9876

Run:

```cmd
netstat -ano | findstr :9876
```

Example output:

```cmd
TCP    0.0.0.0:9876           0.0.0.0:0              LISTENING       4768
```

The last column is the **PID** (Process ID).

![findstr](https://github.com/user-attachments/assets/5135706a-2415-4e13-b7fc-56d6aac98995)

---

## 3. Kill the Process

Replace `4768` with the PID from your output.

```cmd
taskkill /PID 4768 /F
```

Expected output:

```cmd
SUCCESS: The process with PID 4768 has been terminated.
```

![taskkill](https://github.com/user-attachments/assets/70735d82-b7d1-4954-9419-7b9e7750e04d)

---

## 4. Run the Connection Script

Navigate to your openswarm scripts directory and run:

```bash
./connect-burp.sh
```

![connect-burp](https://github.com/user-attachments/assets/58471248-6643-48d1-97e3-978440b41811)

---

## Verification

After the script completes successfully, you should see:

- ✅ Burp MCP running
- ✅ Python proxy started
- ✅ Proxy verification successful
- ✅ OpenCode configuration updated
- ✅ WSTG MCP server started

Finally, **restart OpenCode** and begin using the Burp MCP integration.

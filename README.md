# socket-state-view

CLI tool to inspect socket connection states in real time. Basically a cleaner way to see what's happening with your network connections without memorizing netstat flags.

## Why I built this

Sometimes you just need to quickly check:
- What ports are listening
- Which connections are stuck in TIME_WAIT
- What process is holding onto a socket
- Whether that suspicious connection is still there

`ss` and `netstat` are fine but I wanted something simpler for daily use.

## Quick start

```bash
python3 socket_state_view.py
```

That's it. Shows all TCP sockets with their states.

## Common use cases

### See all connections
```bash
python3 socket_state_view.py
```

### Find established connections only
```bash
python3 socket_state_view.py -s established
```

### Check specific ports
```bash
python3 socket_state_view.py -p 80,443,8080
```

### Include UDP sockets
```bash
python3 socket_state_view.py --udp
```

### Watch mode (refreshes automatically)
```bash
python3 socket_state_view.py --watch -i 2
```

### Get summary stats
```bash
python3 socket_state_view.py --summary
```

### See which process owns each socket
```bash
python3 socket_state_view.py --process
```

### Output as JSON
```bash
python3 socket_state_view.py --json
```

## Output format

```
Local Address                Remote Address               State          Proto
--------------------------------------------------------------------------------
0.0.0.0:22                   0.0.0.0:0                    LISTEN         TCP
192.168.1.5:443              10.0.0.50:52341              ESTABLISHED    TCP
192.168.1.5:80               10.0.0.51:48291              TIME_WAIT      TCP
--------------------------------------------------------------------------------
Total: 3 socket(s)
```

## Socket states explained

| State | What it means |
|-------|---------------|
| LISTEN | Waiting for incoming connections |
| ESTABLISHED | Active connection |
| SYN_SENT | Trying to connect |
| SYN_RECV | Connection request received |
| FIN_WAIT1/2 | Closing connection |
| TIME_WAIT | Waiting to clean up (normal) |
| CLOSE_WAIT | Remote side closed, waiting for local close |
| CLOSING | Both sides closing simultaneously |

## Requirements

- Python 3.6+
- Linux (reads from `/proc/net/tcp`)
- Root helps for process lookup but not required for basic usage

## Notes

- Reads directly from `/proc/net/tcp` and `/proc/net/udp`
- IPv6 supported by default, use `--ipv4-only` to skip
- Process lookup requires reading `/proc/[pid]/fd` which may need elevated permissions
- No external dependencies, just stdlib

## License

Do whatever you want with it.

#!/usr/bin/env python3
"""
socket-state-view - CLI tool to inspect socket connection states in real time
"""

import argparse
import os
import sys
import time
from collections import defaultdict
from datetime import datetime

SOCKET_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

PROC_TCP_PATH = "/proc/net/tcp"
PROC_TCP6_PATH = "/proc/net/tcp6"
PROC_UDP_PATH = "/proc/net/udp"
PROC_UDP6_PATH = "/proc/net/udp6"


def parse_hex_address(hex_addr):
    """Convert hex address to IP:port format."""
    parts = hex_addr.split(":")
    if len(parts) != 2:
        return None, None
    ip_hex, port_hex = parts
    try:
        ip_int = int(ip_hex, 16)
        ip = ".".join(str((ip_int >> (8 * i)) & 0xFF) for i in range(4))
        port = int(port_hex, 16)
        return ip, port
    except ValueError:
        return None, None


def parse_hex_address_v6(hex_addr):
    """Convert IPv6 hex address to IP:port format."""
    parts = hex_addr.split(":")
    if len(parts) != 2:
        return None, None
    ip_hex, port_hex = parts
    try:
        port = int(port_hex, 16)
        if len(ip_hex) == 32:
            groups = [ip_hex[i:i+4] for i in range(0, 32, 4)]
            ip = ":".join(groups)
        else:
            ip = ip_hex
        return ip, port
    except ValueError:
        return None, None


def get_socket_state(state_hex):
    """Get human-readable socket state from hex code."""
    return SOCKET_STATES.get(state_hex.upper(), f"UNKNOWN({state_hex})")


def read_proc_file(path):
    """Read and parse a /proc/net file."""
    sockets = []
    if not os.path.exists(path):
        return sockets
    try:
        with open(path, "r") as f:
            lines = f.readlines()[1:]
            for line in lines:
                parts = line.split()
                if len(parts) < 12:
                    continue
                local_addr = parts[1]
                remote_addr = parts[2]
                state = parts[3]
                inode = parts[9] if len(parts) > 9 else "unknown"
                uid = parts[7] if len(parts) > 7 else "unknown"
                sockets.append({
                    "local": local_addr,
                    "remote": remote_addr,
                    "state": state,
                    "inode": inode,
                    "uid": uid,
                    "type": "tcp6" if "tcp6" in path else "udp6" if "udp6" in path else "tcp" if "tcp" in path else "udp",
                })
    except (IOError, PermissionError):
        pass
    return sockets


def get_process_for_socket(inode):
    """Try to find the process owning a socket."""
    for pid_dir in os.listdir("/proc"):
        if not pid_dir.isdigit():
            continue
        fd_path = f"/proc/{pid_dir}/fd"
        if not os.path.isdir(fd_path):
            continue
        try:
            for fd in os.listdir(fd_path):
                try:
                    link = os.readlink(f"{fd_path}/{fd}")
                    if f"socket:[{inode}]" in link:
                        cmd_path = f"/proc/{pid_dir}/cmdline"
                        with open(cmd_path, "r") as f:
                            cmdline = f.read().replace("\x00", " ").strip()
                        return f"{pid_dir}/{cmdline}"
                except (OSError, IOError):
                    continue
        except (OSError, PermissionError):
            continue
    return "-"


def format_address(addr, addr_type):
    """Format address for display."""
    if addr_type in ("tcp6", "udp6"):
        ip, port = parse_hex_address_v6(addr)
    else:
        ip, port = parse_hex_address(addr)
    if ip is None:
        return f"{addr}:?"
    return f"{ip}:{port}"


def collect_sockets(tcp=True, udp=False, ipv6=True):
    """Collect all socket information."""
    all_sockets = []
    if tcp:
        all_sockets.extend(read_proc_file(PROC_TCP_PATH))
        if ipv6:
            all_sockets.extend(read_proc_file(PROC_TCP6_PATH))
    if udp:
        all_sockets.extend(read_proc_file(PROC_UDP_PATH))
        if ipv6:
            all_sockets.extend(read_proc_file(PROC_UDP6_PATH))
    return all_sockets


def filter_sockets(sockets, state_filter=None, port_filter=None, protocol_filter=None):
    """Filter sockets based on criteria."""
    result = []
    for sock in sockets:
        if state_filter:
            sock_state = get_socket_state(sock["state"])
            if not any(s.lower() in sock_state.lower() for s in state_filter):
                continue
        if port_filter:
            local_ip, local_port = parse_hex_address(sock["local"])
            if local_port not in port_filter:
                continue
        if protocol_filter:
            if sock["type"] not in protocol_filter:
                continue
        result.append(sock)
    return result


def display_sockets(sockets, show_process=False):
    """Display socket information in table format."""
    if not sockets:
        print("No sockets found matching criteria.")
        return
    print(f"\n{'Local Address':<28} {'Remote Address':<28} {'State':<14} {'Proto':<6}")
    print("-" * 80)
    for sock in sockets:
        local = format_address(sock["local"], sock["type"])
        remote = format_address(sock["remote"], sock["type"])
        state = get_socket_state(sock["state"])
        proto = sock["type"].upper()
        process_info = ""
        if show_process:
            process_info = f" {get_process_for_socket(sock['inode'])}"
        print(f"{local:<28} {remote:<28} {state:<14} {proto:<6}{process_info}")
    print("-" * 80)
    print(f"Total: {len(sockets)} socket(s)\n")


def display_summary(sockets):
    """Display summary of socket states."""
    state_counts = defaultdict(int)
    proto_counts = defaultdict(int)
    for sock in sockets:
        state = get_socket_state(sock["state"])
        state_counts[state] += 1
        proto_counts[sock["type"]] += 1
    print("\n=== Socket State Summary ===")
    print("\nBy State:")
    for state, count in sorted(state_counts.items()):
        print(f"  {state}: {count}")
    print("\nBy Protocol:")
    for proto, count in sorted(proto_counts.items()):
        print(f"  {proto.upper()}: {count}")
    print(f"\nTotal sockets: {len(sockets)}\n")


def output_json(sockets, show_process=False):
    """Output socket information in JSON format."""
    import json
    output = []
    for sock in sockets:
        local_ip, local_port = parse_hex_address(sock["local"]) if sock["type"] in ("tcp", "udp") else parse_hex_address_v6(sock["local"])
        remote_ip, remote_port = parse_hex_address(sock["remote"]) if sock["type"] in ("tcp", "udp") else parse_hex_address_v6(sock["remote"])
        entry = {
            "local_address": f"{local_ip}:{local_port}" if local_ip else sock["local"],
            "remote_address": f"{remote_ip}:{remote_port}" if remote_ip else sock["remote"],
            "state": get_socket_state(sock["state"]),
            "protocol": sock["type"].upper(),
            "inode": sock["inode"],
            "uid": sock["uid"],
        }
        if show_process:
            entry["process"] = get_process_for_socket(sock["inode"])
        output.append(entry)
    print(json.dumps(output, indent=2))


def watch_mode(interval, state_filter=None, port_filter=None, protocol_filter=None, show_process=False):
    """Continuously monitor socket states."""
    print(f"Monitoring sockets every {interval} seconds. Press Ctrl+C to stop.\n")
    try:
        while True:
            os.system("clear" if os.name == "posix" else "cls")
            print(f"=== Socket State View - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} ===")
            sockets = collect_sockets()
            filtered = filter_sockets(sockets, state_filter, port_filter, protocol_filter)
            display_sockets(filtered, show_process)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="Inspect socket connection states in real time",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                      Show all TCP sockets
  %(prog)s -s established       Show only established connections
  %(prog)s -p 80,443            Filter by local ports
  %(prog)s --udp                Include UDP sockets
  %(prog)s --watch -i 2         Continuous monitoring every 2 seconds
  %(prog)s --summary            Show summary statistics
        """
    )
    parser.add_argument("-s", "--state", help="Filter by state (e.g., established, listen, time_wait)")
    parser.add_argument("-p", "--port", help="Filter by local port(s), comma-separated")
    parser.add_argument("--udp", action="store_true", help="Include UDP sockets")
    parser.add_argument("--ipv4-only", action="store_true", help="Show only IPv4 sockets")
    parser.add_argument("--watch", action="store_true", help="Continuous monitoring mode")
    parser.add_argument("-i", "--interval", type=int, default=2, help="Watch interval in seconds")
    parser.add_argument("--summary", action="store_true", help="Show summary statistics")
    parser.add_argument("--process", action="store_true", help="Show owning process for each socket")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    args = parser.parse_args()

    state_filter = None
    if args.state:
        state_filter = [s.strip().lower() for s in args.state.split(",")]

    port_filter = None
    if args.port:
        try:
            port_filter = [int(p.strip()) for p in args.port.split(",")]
        except ValueError:
            print("Error: Invalid port number")
            sys.exit(1)

    protocol_filter = None
    if args.udp:
        protocol_filter = ["tcp", "tcp6", "udp", "udp6"]
    else:
        protocol_filter = ["tcp", "tcp6"]

    ipv6 = not args.ipv4_only

    if args.watch:
        watch_mode(args.interval, state_filter, port_filter, protocol_filter, args.process)
    else:
        sockets = collect_sockets(tcp=True, udp=args.udp, ipv6=ipv6)
        filtered = filter_sockets(sockets, state_filter, port_filter, protocol_filter)
        if args.json:
            output_json(filtered, args.process)
        elif args.summary:
            display_summary(filtered)
        else:
            display_sockets(filtered, args.process)


if __name__ == "__main__":
    main()

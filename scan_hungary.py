#!/usr/bin/env python3
"""
Hungarian IP Minecraft Scanner

Specialized scanner for scanning individual IP addresses from hungary_full_ips.txt
Optimized for large lists of individual IPs rather than CIDR ranges.
"""

import asyncio
import argparse
import json
import csv
import time
import sys
import logging
from typing import List
from minecraft_scanner import MinecraftScanner, OutputManager, MinecraftServerInfo

def read_ip_list(filename: str) -> List[str]:
    """Read list of individual IP addresses from file"""
    ips = []
    try:
        with open(filename, 'r') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if line and not line.startswith('#'):
                    # Basic IP validation
                    parts = line.split('.')
                    if len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts):
                        ips.append(line)
                    else:
                        logging.warning(f"Invalid IP on line {line_num}: {line}")
    except FileNotFoundError:
        logging.error(f"File not found: {filename}")
        return []
    except Exception as e:
        logging.error(f"Error reading file {filename}: {str(e)}")
        return []
    
    return ips

async def main():
    parser = argparse.ArgumentParser(
        description="Hungarian Minecraft Server Scanner - Scan individual IPs for Minecraft servers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --input hungary_full_ips.txt --output hungary_results
  %(prog)s --input hungary_full_ips.txt --ports 25565,25566 --rate 150
  %(prog)s --input hungary_full_ips.txt --timeout 3 --verbose --batch-size 5000
        """
    )
    
    parser.add_argument(
        '--input', '-i',
        default='hungary_full_ips.txt',
        help='File containing IP addresses (one per line, default: hungary_full_ips.txt)'
    )
    
    parser.add_argument(
        '--ports', '-p',
        default='25565,25566,25575,25577',
        help='Comma-separated list of ports to scan (default: 25565,25566,25575,25577)'
    )
    
    parser.add_argument(
        '--rate', '-r',
        type=int,
        default=100,
        help='Maximum concurrent connections (default: 100)'
    )
    
    parser.add_argument(
        '--timeout', '-t',
        type=float,
        default=2.0,
        help='Connection timeout in seconds (default: 2.0)'
    )
    
    parser.add_argument(
        '--output', '-o',
        default='hungary_minecraft_scan',
        help='Output filename prefix (default: hungary_minecraft_scan)'
    )
    
    parser.add_argument(
        '--batch-size', '-b',
        type=int,
        default=2000,
        help='Process IPs in batches for progress reporting (default: 2000)'
    )
    
    parser.add_argument(
        '--max-ips',
        type=int,
        help='Maximum number of IPs to scan (for testing, scans all if not specified)'
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose logging'
    )
    
    args = parser.parse_args()
    
    # Setup logging
    level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Parse ports
    try:
        ports = [int(p.strip()) for p in args.ports.split(',')]
    except ValueError:
        logging.error("Invalid port format. Use comma-separated integers.")
        return 1
    
    # Read IP addresses
    logging.info(f"Reading IP addresses from {args.input}...")
    all_ips = read_ip_list(args.input)
    
    if not all_ips:
        logging.error("No valid IP addresses found")
        return 1
    
    logging.info(f"Loaded {len(all_ips)} IP addresses")
    
    # Limit IPs if specified
    if args.max_ips and args.max_ips < len(all_ips):
        all_ips = all_ips[:args.max_ips]
        logging.info(f"Limited to first {args.max_ips} IPs for testing")
    
    # Generate scan targets
    targets = []
    for ip in all_ips:
        for port in ports:
            targets.append((ip, port))
    
    total_targets = len(targets)
    logging.info(f"Scanning {total_targets} targets ({len(all_ips)} IPs × {len(ports)} ports)")
    logging.info(f"Using {args.rate} concurrent connections with {args.timeout}s timeout")
    
    # Initialize scanner
    scanner = MinecraftScanner(timeout=args.timeout, max_concurrent=args.rate)
    
    # Perform scanning with progress reporting
    start_time = time.time()
    results = []
    
    for i in range(0, total_targets, args.batch_size):
        batch = targets[i:i + args.batch_size]
        batch_num = i // args.batch_size + 1
        total_batches = (total_targets + args.batch_size - 1) // args.batch_size
        
        logging.info(f"Processing batch {batch_num}/{total_batches} ({len(batch)} targets)")
        
        # Show estimated completion time
        if i > 0:
            elapsed = time.time() - start_time
            rate = i / elapsed
            remaining = (total_targets - i) / rate
            eta = time.strftime('%H:%M:%S', time.gmtime(remaining))
            logging.info(f"  ETA: {eta} ({rate:.1f} targets/sec)")
        
        tasks = [scanner.scan_server(ip, port) for ip, port in batch]
        batch_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions and count online servers
        batch_online = 0
        for result in batch_results:
            if isinstance(result, MinecraftServerInfo):
                results.append(result)
                if result.online:
                    batch_online += 1
            else:
                logging.debug(f"Scan exception: {result}")
        
        if batch_online > 0:
            logging.info(f"  Found {batch_online} online servers in this batch")
    
    scan_time = time.time() - start_time
    online_count = sum(1 for r in results if r.online)
    
    logging.info(f"Scan completed in {scan_time:.1f} seconds")
    logging.info(f"Found {online_count} online Minecraft servers out of {len(results)} targets")
    logging.info(f"Success rate: {online_count/len(results)*100:.2f}%")
    logging.info(f"Average scan rate: {len(results)/scan_time:.1f} targets/second")
    
    # Show online servers summary
    if online_count > 0:
        online_servers = [r for r in results if r.online]
        versions = {}
        total_players = 0
        
        for server in online_servers:
            version = server.version_name or "Unknown"
            versions[version] = versions.get(version, 0) + 1
            total_players += server.players_online
        
        logging.info(f"Online server statistics:")
        logging.info(f"  Total players online: {total_players}")
        logging.info(f"  Version distribution:")
        for version, count in sorted(versions.items(), key=lambda x: x[1], reverse=True):
            logging.info(f"    {version}: {count} servers")
    
    # Write outputs
    output_manager = OutputManager()
    
    try:
        # JSON output
        json_file = f"{args.output}.json"
        output_manager.write_json(results, json_file)
        logging.info(f"JSON results written to {json_file}")
        
        # CSV output
        csv_file = f"{args.output}.csv"
        output_manager.write_csv(results, csv_file)
        logging.info(f"CSV results written to {csv_file}")
        
        # Human-readable output
        log_file = f"{args.output}.log"
        output_manager.write_human_readable(results, log_file)
        logging.info(f"Human-readable log written to {log_file}")
        
        # Create online-only results
        if online_count > 0:
            online_results = [r for r in results if r.online]
            
            online_json = f"{args.output}_online_only.json"
            output_manager.write_json(online_results, online_json)
            logging.info(f"Online-only JSON written to {online_json}")
            
            online_csv = f"{args.output}_online_only.csv"
            output_manager.write_csv(online_results, online_csv)
            logging.info(f"Online-only CSV written to {online_csv}")
        
    except Exception as e:
        logging.error(f"Error writing output files: {str(e)}")
        return 1
    
    return 0

if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
        sys.exit(exit_code)
    except KeyboardInterrupt:
        logging.info("Scan interrupted by user")
        sys.exit(1)
    except Exception as e:
        logging.error(f"Unexpected error: {str(e)}")
        sys.exit(1)
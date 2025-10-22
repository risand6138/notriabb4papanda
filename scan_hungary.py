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
import signal
import logging
from typing import List
from minecraft_scanner import MinecraftScanner, OutputManager, MinecraftServerInfo

class ScanProgress:
    """Track scan progress and handle graceful shutdown"""
    def __init__(self, output_prefix: str):
        self.output_prefix = output_prefix
        self.results = []
        self.total_scanned = 0
        self.total_online = 0
        self.interrupted = False
        
        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)
    
    def signal_handler(self, signum, frame):
        """Handle Ctrl+C gracefully"""
        print(f"\n🛑 Scan interrupted! Saving {len(self.results)} results...")
        self.interrupted = True
        self.save_progress()
    
    def add_results(self, batch_results: List[MinecraftServerInfo]):
        """Add batch results and update counters"""
        batch_online = 0
        for result in batch_results:
            if isinstance(result, MinecraftServerInfo):
                self.results.append(result)
                self.total_scanned += 1
                if result.online:
                    self.total_online += 1
                    batch_online += 1
        return batch_online
    
    def save_progress(self):
        """Save current progress to files"""
        if not self.results:
            print("❌ No results to save")
            return
        
        try:
            output_manager = OutputManager()
            
            # Save with timestamp for interrupted scans
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            prefix = f"{self.output_prefix}_interrupted_{timestamp}"
            
            # JSON output
            json_file = f"{prefix}.json"
            output_manager.write_json(self.results, json_file)
            print(f"💾 Progress saved to {json_file}")
            
            # CSV output  
            csv_file = f"{prefix}.csv"
            output_manager.write_csv(self.results, csv_file)
            print(f"💾 Progress saved to {csv_file}")
            
            # Human-readable log
            log_file = f"{prefix}.log"
            output_manager.write_human_readable(self.results, log_file)
            print(f"💾 Progress saved to {log_file}")
            
            # Online-only results if any found
            online_results = [r for r in self.results if r.online]
            if online_results:
                online_json = f"{prefix}_online_only.json"
                output_manager.write_json(online_results, online_json)
                print(f"💾 Online servers saved to {online_json}")
            
            print(f"✅ Saved {len(self.results)} results ({len(online_results)} online servers)")
            
        except Exception as e:
            print(f"❌ Error saving progress: {str(e)}")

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
    
    # Initialize progress tracker
    progress = ScanProgress(args.output)
    
    # Perform scanning with progress reporting
    start_time = time.time()
    
    try:
        for i in range(0, total_targets, args.batch_size):
            # Check if interrupted
            if progress.interrupted:
                break
                
            batch = targets[i:i + args.batch_size]
            batch_num = i // args.batch_size + 1
            total_batches = (total_targets + args.batch_size - 1) // args.batch_size
            
            # Show estimated completion time
            if i > 0:
                elapsed = time.time() - start_time
                rate = i / elapsed
                remaining = (total_targets - i) / rate
                eta = time.strftime('%H:%M:%S', time.gmtime(remaining))
                print(f"📊 Batch {batch_num}/{total_batches} | ETA: {eta} | Rate: {rate:.1f}/sec | MC Servers: {progress.total_online} 🎮")
            else:
                print(f"📊 Batch {batch_num}/{total_batches} | Starting scan... | MC Servers: 0 🎮")
            
            tasks = [scanner.scan_server(ip, port) for ip, port in batch]
            batch_results = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Add results and get online count for this batch
            batch_online = progress.add_results(batch_results)
            
            # Real-time update with Minecraft server count
            if batch_online > 0:
                print(f"🎮 +{batch_online} NEW Minecraft servers found! Total: {progress.total_online}")
            
            # Log exceptions
            for result in batch_results:
                if not isinstance(result, MinecraftServerInfo):
                    logging.debug(f"Scan exception: {result}")
    
    except KeyboardInterrupt:
        print(f"\n🛑 Ctrl+C detected! Saving progress...")
        progress.interrupted = True
        progress.save_progress()
        return 1
    
    scan_time = time.time() - start_time
    results = progress.results
    online_count = progress.total_online
    
    print(f"\n🎯 SCAN COMPLETE!")
    print(f"⏱️  Time: {scan_time:.1f} seconds")
    print(f"🎮 Minecraft servers found: {online_count}")
    print(f"📊 Total targets scanned: {len(results)}")
    print(f"✅ Success rate: {online_count/len(results)*100:.2f}%")
    print(f"⚡ Average rate: {len(results)/scan_time:.1f} targets/second")
    
    # Show online servers summary
    if online_count > 0:
        online_servers = [r for r in results if r.online]
        versions = {}
        total_players = 0
        
        for server in online_servers:
            version = server.version_name or "Unknown"
            versions[version] = versions.get(version, 0) + 1
            total_players += server.players_online
        
        print(f"📈 Online server statistics:")
        print(f"👥 Total players online: {total_players}")
        print(f"🎯 Version distribution:")
        for version, count in sorted(versions.items(), key=lambda x: x[1], reverse=True):
            print(f"   {version}: {count} servers")
    
    # Write outputs
    output_manager = OutputManager()
    
    try:
        # JSON output
        json_file = f"{args.output}.json"
        output_manager.write_json(results, json_file)
        print(f"💾 JSON results: {json_file}")
        
        # CSV output
        csv_file = f"{args.output}.csv"
        output_manager.write_csv(results, csv_file)
        print(f"💾 CSV results: {csv_file}")
        
        # Human-readable output
        log_file = f"{args.output}.log"
        output_manager.write_human_readable(results, log_file)
        print(f"💾 Log file: {log_file}")
        
        # Create online-only results
        if online_count > 0:
            online_results = [r for r in results if r.online]
            
            online_json = f"{args.output}_online_only.json"
            output_manager.write_json(online_results, online_json)
            print(f"🎮 Online-only JSON: {online_json}")
            
            online_csv = f"{args.output}_online_only.csv"
            output_manager.write_csv(online_results, online_csv)
            print(f"🎮 Online-only CSV: {online_csv}")
        
    except Exception as e:
        logging.error(f"Error writing output files: {str(e)}")
        return 1
    
    return 0

if __name__ == "__main__":
    try:
        exit_code = asyncio.run(main())
        sys.exit(exit_code)
    except KeyboardInterrupt:
        print(f"\n🛑 Final interrupt - exiting...")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Unexpected error: {str(e)}")
        sys.exit(1)
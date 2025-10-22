#!/usr/bin/env python3
"""
Minecraft Server Scanner

A high-performance scanner for detecting Minecraft servers across IP ranges.
Supports concurrent scanning, multiple output formats, and comprehensive server information extraction.
"""

import asyncio
import argparse
import json
import csv
import time
import re
import struct
import socket
import sys
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from ipaddress import IPv4Network, IPv4Address
import logging

__version__ = "1.0.0"


@dataclass
class MinecraftServerInfo:
    """Data structure for Minecraft server information"""
    ip: str
    port: int
    online: bool
    latency_ms: float
    version_name: str = ""
    protocol: int = 0
    players_online: int = 0
    players_max: int = 0
    motd_raw: str = ""
    motd_clean: str = ""
    favicon_present: bool = False


class MinecraftProtocol:
    """Handles Minecraft server protocol communication"""
    
    @staticmethod
    def pack_varint(value: int) -> bytes:
        """Pack an integer as a varint"""
        data = b''
        while value >= 0x80:
            data += bytes([value & 0x7F | 0x80])
            value >>= 7
        data += bytes([value])
        return data
    
    @staticmethod
    def unpack_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
        """Unpack a varint from bytes, returns (value, new_offset)"""
        value = 0
        position = 0
        current_offset = offset
        
        while current_offset < len(data):
            current_byte = data[current_offset]
            value |= (current_byte & 0x7F) << position
            current_offset += 1
            
            if (current_byte & 0x80) == 0:
                break
                
            position += 7
            if position >= 32:
                raise ValueError("VarInt is too big")
        
        return value, current_offset
    
    @staticmethod
    def pack_string(text: str) -> bytes:
        """Pack a string for Minecraft protocol"""
        encoded = text.encode('utf-8')
        return MinecraftProtocol.pack_varint(len(encoded)) + encoded
    
    @staticmethod
    def create_status_request(host: str, port: int) -> bytes:
        """Create a Minecraft status request packet"""
        # Handshake packet
        protocol_version = MinecraftProtocol.pack_varint(47)  # 1.8.x protocol
        server_address = MinecraftProtocol.pack_string(host)
        server_port = struct.pack('>H', port)
        next_state = MinecraftProtocol.pack_varint(1)  # Status
        
        handshake_data = protocol_version + server_address + server_port + next_state
        handshake_packet = MinecraftProtocol.pack_varint(0) + handshake_data  # packet ID 0
        handshake_length = MinecraftProtocol.pack_varint(len(handshake_packet))
        
        # Status request packet
        status_request = MinecraftProtocol.pack_varint(0)  # packet ID 0, no data
        status_length = MinecraftProtocol.pack_varint(len(status_request))
        
        return handshake_length + handshake_packet + status_length + status_request


class MOTDCleaner:
    """Utility class for cleaning Minecraft MOTD text"""
    
    @staticmethod
    def clean_motd(motd: str) -> str:
        """Remove Minecraft color codes and control characters from MOTD"""
        if not motd:
            return ""
        
        # Remove § color codes (§ followed by any character)
        cleaned = re.sub(r'§.', '', motd)
        
        # Remove other common control characters
        cleaned = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', cleaned)
        
        # Clean up extra whitespace
        cleaned = re.sub(r'\s+', ' ', cleaned).strip()
        
        return cleaned


class MinecraftScanner:
    """Main scanner class for Minecraft servers"""
    
    def __init__(self, timeout: float = 2.0, max_concurrent: int = 100):
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.protocol = MinecraftProtocol()
        self.motd_cleaner = MOTDCleaner()
        
    async def scan_server(self, ip: str, port: int) -> MinecraftServerInfo:
        """Scan a single Minecraft server"""
        async with self.semaphore:
            start_time = time.time()
            
            try:
                # Create connection
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=self.timeout
                )
                
                try:
                    # Send status request
                    request = self.protocol.create_status_request(ip, port)
                    writer.write(request)
                    await writer.drain()
                    
                    # Read response
                    response_data = await asyncio.wait_for(
                        reader.read(4096),
                        timeout=self.timeout
                    )
                    
                    # Parse response
                    server_info = self._parse_status_response(response_data, ip, port)
                    server_info.latency_ms = round((time.time() - start_time) * 1000, 2)
                    server_info.online = True
                    
                    return server_info
                    
                finally:
                    writer.close()
                    await writer.wait_closed()
                    
            except Exception as e:
                logging.debug(f"Failed to scan {ip}:{port} - {str(e)}")
                return MinecraftServerInfo(
                    ip=ip,
                    port=port,
                    online=False,
                    latency_ms=round((time.time() - start_time) * 1000, 2)
                )
    
    def _parse_status_response(self, data: bytes, ip: str, port: int) -> MinecraftServerInfo:
        """Parse Minecraft server status response"""
        try:
            # Skip packet length
            packet_length, offset = self.protocol.unpack_varint(data, 0)
            
            # Skip packet ID
            packet_id, offset = self.protocol.unpack_varint(data, offset)
            
            # Get JSON length
            json_length, offset = self.protocol.unpack_varint(data, offset)
            
            # Extract JSON data
            json_data = data[offset:offset + json_length].decode('utf-8')
            status = json.loads(json_data)
            
            # Extract server information
            version_info = status.get('version', {})
            players_info = status.get('players', {})
            description = status.get('description', {})
            favicon = status.get('favicon', '')
            
            # Handle MOTD (can be string or object)
            motd_raw = ""
            if isinstance(description, str):
                motd_raw = description
            elif isinstance(description, dict):
                motd_raw = description.get('text', '')
                # Handle additional formatting in complex descriptions
                if 'extra' in description:
                    for extra in description['extra']:
                        if isinstance(extra, dict) and 'text' in extra:
                            motd_raw += extra['text']
            
            return MinecraftServerInfo(
                ip=ip,
                port=port,
                online=True,
                latency_ms=0,  # Will be set by caller
                version_name=version_info.get('name', ''),
                protocol=version_info.get('protocol', 0),
                players_online=players_info.get('online', 0),
                players_max=players_info.get('max', 0),
                motd_raw=motd_raw,
                motd_clean=self.motd_cleaner.clean_motd(motd_raw),
                favicon_present=bool(favicon)
            )
            
        except Exception as e:
            logging.debug(f"Failed to parse response from {ip}:{port} - {str(e)}")
            return MinecraftServerInfo(
                ip=ip,
                port=port,
                online=True,  # Connection succeeded but parsing failed
                latency_ms=0,
                motd_raw="[Parse Error]",
                motd_clean="[Parse Error]"
            )


class IPRangeParser:
    """Utility class for parsing IP ranges and networks"""
    
    @staticmethod
    def parse_ip_ranges(ip_ranges: List[str]) -> List[str]:
        """Parse CIDR ranges into individual IP addresses"""
        all_ips = []
        
        for ip_range in ip_ranges:
            try:
                network = IPv4Network(ip_range.strip(), strict=False)
                # Limit to reasonable sizes to prevent memory issues
                if network.num_addresses > 100000:
                    logging.warning(f"Skipping large network {ip_range} ({network.num_addresses} addresses)")
                    continue
                    
                for ip in network.hosts():
                    all_ips.append(str(ip))
                    
            except Exception as e:
                logging.error(f"Invalid IP range: {ip_range} - {str(e)}")
                
        return all_ips


class OutputManager:
    """Handles output formatting and file writing"""
    
    @staticmethod
    def write_json(results: List[MinecraftServerInfo], filename: str):
        """Write results to JSON file"""
        data = [asdict(result) for result in results]
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    
    @staticmethod
    def write_csv(results: List[MinecraftServerInfo], filename: str):
        """Write results to CSV file"""
        if not results:
            return
            
        fieldnames = list(asdict(results[0]).keys())
        
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for result in results:
                writer.writerow(asdict(result))
    
    @staticmethod
    def write_human_readable(results: List[MinecraftServerInfo], filename: str):
        """Write human-readable log file"""
        online_servers = [r for r in results if r.online]
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(f"Minecraft Server Scan Results\n")
            f.write(f"============================\n\n")
            f.write(f"Total servers scanned: {len(results)}\n")
            f.write(f"Online servers found: {len(online_servers)}\n\n")
            
            if online_servers:
                f.write("Online Servers:\n")
                f.write("-" * 80 + "\n")
                
                for server in online_servers:
                    f.write(f"{server.ip}:{server.port}\n")
                    f.write(f"  Version: {server.version_name} (Protocol {server.protocol})\n")
                    f.write(f"  Players: {server.players_online}/{server.players_max}\n")
                    f.write(f"  Latency: {server.latency_ms}ms\n")
                    f.write(f"  MOTD: {server.motd_clean}\n")
                    f.write(f"  Favicon: {'Yes' if server.favicon_present else 'No'}\n")
                    f.write("\n")


def setup_logging(verbose: bool = False):
    """Setup logging configuration"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )


async def main():
    """Main application entry point"""
    parser = argparse.ArgumentParser(
        description="Minecraft Server Scanner - Scan IP ranges for Minecraft servers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --input ranges.txt --output results
  %(prog)s --input ranges.txt --ports 25565,25566 --rate 50
  %(prog)s --input ranges.txt --timeout 3 --verbose
        """
    )
    
    parser.add_argument(
        '--input', '-i',
        required=True,
        help='File containing IP ranges (one CIDR range per line)'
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
        default='minecraft_scan_results',
        help='Output filename prefix (default: minecraft_scan_results)'
    )
    
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose logging'
    )
    
    parser.add_argument(
        '--version',
        action='version',
        version=f'%(prog)s {__version__}'
    )
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.verbose)
    
    # Parse ports
    try:
        ports = [int(p.strip()) for p in args.ports.split(',')]
    except ValueError:
        logging.error("Invalid port format. Use comma-separated integers.")
        return 1
    
    # Read IP ranges
    try:
        with open(args.input, 'r') as f:
            ip_ranges = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except FileNotFoundError:
        logging.error(f"Input file not found: {args.input}")
        return 1
    except Exception as e:
        logging.error(f"Error reading input file: {str(e)}")
        return 1
    
    if not ip_ranges:
        logging.error("No IP ranges found in input file")
        return 1
    
    # Parse IP addresses
    logging.info("Parsing IP ranges...")
    ip_parser = IPRangeParser()
    all_ips = ip_parser.parse_ip_ranges(ip_ranges)
    
    if not all_ips:
        logging.error("No valid IP addresses found")
        return 1
    
    logging.info(f"Found {len(all_ips)} IP addresses to scan")
    
    # Generate scan targets
    targets = []
    for ip in all_ips:
        for port in ports:
            targets.append((ip, port))
    
    logging.info(f"Scanning {len(targets)} targets with {args.rate} concurrent connections")
    
    # Initialize scanner
    scanner = MinecraftScanner(timeout=args.timeout, max_concurrent=args.rate)
    
    # Perform scanning
    start_time = time.time()
    results = []
    
    # Process in batches to show progress
    batch_size = 1000
    for i in range(0, len(targets), batch_size):
        batch = targets[i:i + batch_size]
        logging.info(f"Scanning batch {i//batch_size + 1}/{(len(targets) + batch_size - 1)//batch_size}")
        
        tasks = [scanner.scan_server(ip, port) for ip, port in batch]
        batch_results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions
        for result in batch_results:
            if isinstance(result, MinecraftServerInfo):
                results.append(result)
            else:
                logging.debug(f"Scan exception: {result}")
    
    scan_time = time.time() - start_time
    online_count = sum(1 for r in results if r.online)
    
    logging.info(f"Scan completed in {scan_time:.2f} seconds")
    logging.info(f"Found {online_count} online servers out of {len(results)} targets")
    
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
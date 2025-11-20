#!/usr/bin/env python3
"""
Analyze access logs from a gzip-compressed file to identify suspicious activity
on insurance and cyber attack data files.
"""

import gzip
import json
import re
from datetime import datetime
from collections import defaultdict
from pathlib import Path


def parse_apache_log_line(line):
    """
    Parse an Apache combined log format line.
    Format: IP - - [date/time] "METHOD path HTTP/version" status size "referer" "user-agent"
    """
    # Pattern for Apache combined log format
    pattern = r'(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^ ]+) [^"]*" (\d+) (\S+) "[^"]*" "[^"]*"'
    match = re.match(pattern, line)
    if match:
        ip = match.group(1)
        timestamp_str = match.group(2)  # Format: 03/Nov/2025:10:30:45 +0000
        method = match.group(3)
        resource = match.group(4)
        status = match.group(5)
        
        return {
            'ip': ip,
            'timestamp_str': timestamp_str,
            'method': method,
            'resource': resource,
            'status': status
        }
    return None


def parse_timestamp(timestamp_str):
    """Parse Apache log timestamp format: 03/Nov/2025:10:30:45 +0000"""
    try:
        # Remove timezone info for parsing
        ts = timestamp_str.split(' ')[0]
        dt = datetime.strptime(ts, '%d/%b/%Y:%H:%M:%S')
        return dt
    except Exception:
        return None


def time_is_between(dt, start_hour, start_min, end_hour, end_min):
    """Check if time is between two times on the same day"""
    if dt is None:
        return False
    hour = dt.hour
    minute = dt.minute
    
    start_total = start_hour * 60 + start_min
    end_total = end_hour * 60 + end_min
    current_total = hour * 60 + minute
    
    return start_total <= current_total <= end_total


def filter_logs(gz_file_path):
    """
    Read and filter logs from gzip file.
    Filter: GET requests for /assur/am24 or /cyberpme/cyb on 3/11/2025 between 9:45-13:00
    """
    logs = defaultdict(lambda: defaultdict(list))
    
    with gzip.open(gz_file_path, 'rt', encoding='utf-8') as f:
        for line in f:
            parsed = parse_apache_log_line(line.strip())
            if not parsed:
                continue
            
            # Filter: GET method only
            if parsed['method'] != 'GET':
                continue
            
            # Filter: correct resource paths
            resource = parsed['resource']
            if not (resource.startswith('/assur/am24') or resource.startswith('/cyberpme/cyb')):
                continue
            
            # Parse timestamp
            dt = parse_timestamp(parsed['timestamp_str'])
            if not dt:
                continue
            
            # Filter: 3/11/2025 between 9:45 and 13:00
            if dt.day != 3 or dt.month != 11 or dt.year != 2025:
                continue
            
            if not time_is_between(dt, 9, 45, 13, 0):
                continue
            
            ip = parsed['ip']
            logs[ip][resource].append(dt)
    
    return logs


def analyze_logs(logs):
    """
    Analyze filtered logs and create structured output.
    Returns: dict with IP -> resource -> {name, count, before_11h15, after_11h30}
    """
    analysis = {}
    
    for ip, resources in logs.items():
        analysis[ip] = {}
        for resource, timestamps in resources.items():
            count = len(timestamps)
            before_11h15 = any(t.hour < 11 or (t.hour == 11 and t.minute < 15) for t in timestamps)
            after_11h30 = any(t.hour > 11 or (t.hour == 11 and t.minute > 30) for t in timestamps)
            
            analysis[ip][resource] = {
                'name': resource,
                'count': count,
                'before_11h15': before_11h15,
                'after_11h30': after_11h30
            }
    
    return analysis


def find_multi_file_access(analysis):
    """
    For each IP, find if it accessed multiple files of the same type.
    Returns dict: IP -> type -> list of resources
    """
    multi_access = defaultdict(lambda: {'assur': [], 'cyber': []})
    
    for ip, resources in analysis.items():
        for resource in resources.keys():
            if resource.startswith('/assur/am24'):
                if resource not in multi_access[ip]['assur']:
                    multi_access[ip]['assur'].append(resource)
            elif resource.startswith('/cyberpme/cyb'):
                if resource not in multi_access[ip]['cyber']:
                    multi_access[ip]['cyber'].append(resource)
    
    # Keep only IPs with multiple files of same type
    result = {}
    for ip, types in multi_access.items():
        if len(types['assur']) > 1 or len(types['cyber']) > 1:
            result[ip] = types
    
    return result


def filter_by_name_length(analysis):
    """
    Filter resources by name length:
    - 23 chars for /assur/am24 files
    - 27 chars for /cyberpme/cyb files
    """
    filtered = {}
    
    for ip, resources in analysis.items():
        filtered[ip] = {}
        for resource, data in resources.items():
            if resource.startswith('/assur/am24') and len(resource) == 23:
                filtered[ip][resource] = data
            elif resource.startswith('/cyberpme/cyb') and len(resource) == 27:
                filtered[ip][resource] = data
    
    # Remove IPs with no valid resources
    filtered = {ip: res for ip, res in filtered.items() if res}
    
    return filtered


def find_ips_per_file(analysis):
    """For each valid resource, find which IPs accessed it"""
    ips_per_file = defaultdict(list)
    
    for ip, resources in analysis.items():
        for resource in resources.keys():
            ips_per_file[resource].append(ip)
    
    return dict(ips_per_file)


def main():
    gz_file = Path('copie_access.log.gz')
    
    if not gz_file.exists():
        print(f"Error: {gz_file} not found")
        return
    
    print("=" * 80)
    print("PHASE 1: Initial Analysis - All matching requests")
    print("=" * 80)
    
    # Phase 1: Initial filtering
    logs = filter_logs(gz_file)
    analysis = analyze_logs(logs)
    
    print(f"\nTotal IPs found: {len(analysis)}")
    print(f"\nAnalysis by IP (first 10 IPs shown):")
    
    for i, (ip, resources) in enumerate(list(analysis.items())[:10]):
        print(f"\n  IP: {ip}")
        for resource, data in resources.items():
            print(f"    - {resource}")
            print(f"      Count: {data['count']}, Before 11h15: {data['before_11h15']}, After 11h30: {data['after_11h30']}")
    
    # Save Phase 1 results
    with open('phase1_analysis.json', 'w') as f:
        json.dump(analysis, f, indent=2, default=str)
    print(f"\n✓ Phase 1 results saved to: phase1_analysis.json")
    
    print("\n" + "=" * 80)
    print("PHASE 2: IPs with Multiple Files of Same Type")
    print("=" * 80)
    
    multi_access = find_multi_file_access(analysis)
    print(f"\nIPs accessing multiple files of same type: {len(multi_access)}")
    
    for ip, types in list(multi_access.items())[:10]:
        print(f"\n  IP: {ip}")
        if types['assur']:
            print(f"    Insurance files accessed ({len(types['assur'])}):")
            for resource in types['assur']:
                print(f"      - {resource}")
        if types['cyber']:
            print(f"    Cyber files accessed ({len(types['cyber'])}):")
            for resource in types['cyber']:
                print(f"      - {resource}")
    
    with open('phase2_multi_access.json', 'w') as f:
        json.dump(multi_access, f, indent=2, default=str)
    print(f"\n✓ Phase 2 results saved to: phase2_multi_access.json")
    
    print("\n" + "=" * 80)
    print("PHASE 3: Filter by Resource Name Length")
    print("=" * 80)
    print("  - 23 chars for /assur/am24 files")
    print("  - 27 chars for /cyberpme/cyb files")
    
    filtered = filter_by_name_length(analysis)
    print(f"\nIPs with valid resource lengths: {len(filtered)}")
    
    for i, (ip, resources) in enumerate(list(filtered.items())[:10]):
        print(f"\n  IP: {ip}")
        for resource, data in resources.items():
            print(f"    - {resource} (len={len(resource)})")
            print(f"      Count: {data['count']}, Before 11h15: {data['before_11h15']}, After 11h30: {data['after_11h30']}")
    
    with open('phase3_filtered_length.json', 'w') as f:
        json.dump(filtered, f, indent=2, default=str)
    print(f"\n✓ Phase 3 results saved to: phase3_filtered_length.json")
    
    print("\n" + "=" * 80)
    print("PHASE 3b: IPs with Multiple Valid Files (After Length Filter)")
    print("=" * 80)
    
    multi_access_filtered = find_multi_file_access(filtered)
    print(f"\nIPs accessing multiple valid files: {len(multi_access_filtered)}")
    
    for ip, types in list(multi_access_filtered.items())[:10]:
        print(f"\n  IP: {ip}")
        if types['assur']:
            print(f"    Insurance files accessed ({len(types['assur'])}):")
            for resource in types['assur']:
                print(f"      - {resource} (len={len(resource)})")
        if types['cyber']:
            print(f"    Cyber files accessed ({len(types['cyber'])}):")
            for resource in types['cyber']:
                print(f"      - {resource} (len={len(resource)})")
    
    with open('phase3b_multi_access_filtered.json', 'w') as f:
        json.dump(multi_access_filtered, f, indent=2, default=str)
    print(f"\n✓ Phase 3b results saved to: phase3b_multi_access_filtered.json")
    
    print("\n" + "=" * 80)
    print("PHASE 4: IPs per Valid Resource")
    print("=" * 80)
    
    ips_per_file = find_ips_per_file(filtered)
    print(f"\nValid resources found: {len(ips_per_file)}")
    
    for resource, ips in list(sorted(ips_per_file.items()))[:15]:
        print(f"\n  Resource: {resource} (len={len(resource)})")
        print(f"  IPs accessing ({len(ips)}): {', '.join(sorted(set(ips)))}")
    
    with open('phase4_ips_per_resource.json', 'w') as f:
        json.dump(ips_per_file, f, indent=2, default=str)
    print(f"\n✓ Phase 4 results saved to: phase4_ips_per_resource.json")
    
    print("\n" + "=" * 80)
    print("Summary")
    print("=" * 80)
    print(f"Phase 1: {len(analysis)} unique IPs")
    print(f"Phase 2: {len(multi_access)} IPs with multiple files of same type")
    print(f"Phase 3: {len(filtered)} IPs after length filtering")
    print(f"Phase 3b: {len(multi_access_filtered)} IPs with multiple valid files")
    print(f"Phase 4: {len(ips_per_file)} valid resources identified")
    print("\nResults exported to JSON files for further analysis")


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""
Generate a readable report from the analysis JSON files
"""

import json
from collections import defaultdict


def generate_report():
    print("=" * 100)
    print("FORENSIC ANALYSIS REPORT: ACCESS LOG INVESTIGATION")
    print("=" * 100)
    print()
    
    # Load phase 1
    with open('phase1_analysis.json') as f:
        phase1 = json.load(f)
    
    with open('phase3_filtered_length.json') as f:
        phase3 = json.load(f)
    
    with open('phase3b_multi_access_filtered.json') as f:
        phase3b = json.load(f)
    
    with open('phase4_ips_per_resource.json') as f:
        phase4 = json.load(f)
    
    print("EXECUTIVE SUMMARY")
    print("-" * 100)
    print(f"Period Analyzed: 03/11/2025 09:45-13:00")
    print(f"Total IPs found: {len(phase1)}")
    print(f"Valid IPs (after length filtering): {len(phase3)}")
    print(f"Suspicious IPs (multiple files of same type): {len(phase3b)}")
    print(f"Unique valid resources accessed: {len(phase4)}")
    print()
    
    print("=" * 100)
    print("HIGH PRIORITY: IPs WITH MULTIPLE ACCESSES TO SAME DATA TYPE")
    print("=" * 100)
    print("These IPs show potential fraudulent pattern - accessing multiple files of same type")
    print()
    
    # Sort by number of files accessed
    suspicious_ips = []
    for ip, types in phase3b.items():
        assur_count = len(types['assur'])
        cyber_count = len(types['cyber'])
        total = assur_count + cyber_count
        suspicious_ips.append((ip, assur_count, cyber_count, total))
    
    suspicious_ips.sort(key=lambda x: x[3], reverse=True)
    
    for ip, assur_count, cyber_count, total in suspicious_ips:
        print(f"\nIP: {ip}")
        print(f"  Insurance files: {assur_count}, Cyber files: {cyber_count}, Total: {total}")
        
        # Show which files
        if phase3b[ip]['assur']:
            for resource in phase3b[ip]['assur']:
                count = phase3[ip][resource]['count']
                before = phase3[ip][resource]['before_11h15']
                after = phase3[ip][resource]['after_11h30']
                print(f"    📄 Insurance: {resource}")
                print(f"       └─ Requests: {count} | Before 11h15: {before} | After 11h30: {after}")
        
        if phase3b[ip]['cyber']:
            for resource in phase3b[ip]['cyber']:
                count = phase3[ip][resource]['count']
                before = phase3[ip][resource]['before_11h15']
                after = phase3[ip][resource]['after_11h30']
                print(f"    🔒 Cyber: {resource}")
                print(f"       └─ Requests: {count} | Before 11h15: {before} | After 11h30: {after}")
    
    print("\n" + "=" * 100)
    print("TOP 10 MOST ACCESSED RESOURCES")
    print("=" * 100)
    
    # Count total access per resource
    resource_stats = []
    for resource, ips in phase4.items():
        total_ips = len(set(ips))
        if resource.startswith('/assur/'):
            rtype = "Insurance"
        else:
            rtype = "Cyber"
        resource_stats.append((resource, total_ips, rtype))
    
    resource_stats.sort(key=lambda x: x[1], reverse=True)
    
    for i, (resource, ip_count, rtype) in enumerate(resource_stats[:10], 1):
        print(f"\n{i}. [{rtype}] {resource}")
        print(f"   Accessed by {ip_count} unique IPs")
        unique_ips = list(set(phase4[resource]))
        for ip in sorted(unique_ips)[:5]:
            if ip in phase3:
                req_count = phase3[ip][resource]['count']
                print(f"     - {ip} ({req_count} requests)")
    
    print("\n" + "=" * 100)
    print("DETAILED ATTACK PATTERNS")
    print("=" * 100)
    
    # Categorize by behavior
    print("\n1. IPs TARGETING MULTIPLE INSURANCE FILES (High Risk)")
    multi_insurance = [(ip, len(types['assur']), types['assur']) 
                       for ip, types in phase3b.items() if len(types['assur']) > 1]
    multi_insurance.sort(key=lambda x: x[1], reverse=True)
    
    if multi_insurance:
        for ip, count, files in multi_insurance:
            print(f"\n   IP: {ip} - Accessed {count} different insurance files")
            total_reqs = sum(phase3[ip][f]['count'] for f in files)
            print(f"   Total requests: {total_reqs}")
            for f in files:
                print(f"     - {f}: {phase3[ip][f]['count']} requests")
    else:
        print("   None found")
    
    print("\n2. IPs TARGETING MULTIPLE CYBER FILES (High Risk)")
    multi_cyber = [(ip, len(types['cyber']), types['cyber']) 
                   for ip, types in phase3b.items() if len(types['cyber']) > 1]
    multi_cyber.sort(key=lambda x: x[1], reverse=True)
    
    if multi_cyber:
        for ip, count, files in multi_cyber:
            print(f"\n   IP: {ip} - Accessed {count} different cyber files")
            total_reqs = sum(phase3[ip][f]['count'] for f in files)
            print(f"   Total requests: {total_reqs}")
            for f in files:
                print(f"     - {f}: {phase3[ip][f]['count']} requests")
    else:
        print("   None found")
    
    print("\n3. IPs WITH ACTIVITY BEFORE 11h15 (Early Access)")
    early_access_ips = []
    for ip, resources in phase3.items():
        for resource, data in resources.items():
            if data['before_11h15']:
                early_access_ips.append(ip)
                break
    
    print(f"   Total IPs with early access: {len(set(early_access_ips))}")
    
    print("\n4. IPs WITH ACTIVITY AFTER 11h30 (Delayed Activity)")
    late_access_ips = []
    for ip, resources in phase3.items():
        for resource, data in resources.items():
            if data['after_11h30']:
                late_access_ips.append(ip)
                break
    
    print(f"   Total IPs with delayed activity: {len(set(late_access_ips))}")
    
    print("\n" + "=" * 100)
    print("RECOMMENDATIONS")
    print("=" * 100)
    print("""
1. IMMEDIATE ACTION: Review the {0} high-priority IPs listed above for potential fraud/unauthorized access
   
2. IP INVESTIGATION: Focus on IPs accessing multiple files of the same type, indicating possible
   systematic data harvesting attempts
   
3. TEMPORAL ANALYSIS: Review timestamp patterns - requests before 11h15 and after 11h30 may indicate
   different attack vectors or compromised systems
   
4. RESOURCE PROTECTION: The {1} most accessed resources should be prioritized for security review
   
5. NETWORK SECURITY: Consider implementing rate limiting and IP reputation checking for the
   identified suspicious IPs
   
6. DATA CLASSIFICATION: Files with valid names (23 chars for insurance, 27 chars for cyber) should
   be prioritized for backup and access log retention
""".format(len(phase3b), len(phase4)))
    
    print("=" * 100)


if __name__ == '__main__':
    generate_report()

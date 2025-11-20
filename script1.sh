#!/bin/bash

# Default values
LOG_DIR="/var/log/SERVEUR"
SEARCH_PATTERN="access.log"

# Function to display usage
usage() {
    echo "Usage: $0 [-d log_directory] [-f log_file] [-s search_pattern] [-w] [-m] [-i] [-t] [-r] [-e]"
    echo "Options:"
    echo "  -d : Specify log directory (default: /var/log/SERVEUR)"
    echo "  -f : Specify a single log file to analyze"
    echo "  -s : Specify search pattern for log files"
    echo "  -w : Count requests per week"
    echo "  -m : Count HTTP methods"
    echo "  -i : Calculate illegitimate methods percentage"
    echo "  -t : Analyze illegitimate requests per week"
    echo "  -r : Resolve IPs making illegitimate requests"
    echo "  -e : Analyze external referrers"
    exit 1
}

# Valid HTTP methods
VALID_METHODS="GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE"

# Process options
while getopts "d:f:s:wmitrehs" opt; do
    case $opt in
        d) LOG_DIR="$OPTARG" ;;
        f) LOG_FILE="$OPTARG" ;;
        s) SEARCH_PATTERN="$OPTARG" ;;
        w) DO_WEEKLY=1 ;;
        m) DO_METHODS=1 ;;
        i) DO_ILLEGITIMATE=1 ;;
        t) DO_TRENDS=1 ;;
        r) DO_RESOLVE=1 ;;
        e) DO_REFERRERS=1 ;;
        h) usage ;;
        \?) usage ;;
    esac
done

# Function to get input files
get_input_files() {
    if [ ! -z "$LOG_FILE" ]; then
        echo "$LOG_FILE"
    else
        find "$LOG_DIR" -type f -name "*$SEARCH_PATTERN*"
    fi
}

# Count requests per week
analyze_weekly() {
    echo "=== Requests per Week ==="
    awk '{
        cmd="date -d \""$4"\" +%V"
        cmd | getline week
        close(cmd)
        count[week]++
    }
    END {
        for (w in count) print "Week " w ": " count[w]
    }' "$1"
}

# Count HTTP methods
analyze_methods() {
    echo "=== HTTP Methods Usage ==="
    awk '{print $6}' "$1" | tr -d '"' | sort | uniq -c | sort -rn
}

# Calculate illegitimate methods percentage
analyze_illegitimate_methods() {
    echo "=== Illegitimate Methods Analysis ==="
    awk -v valid="$VALID_METHODS" '
    {
        gsub(/["]/, "", $6)
        total++
        if ($6 !~ valid) invalid++
    }
    END {
        print "Total requests: " total
        print "Invalid methods: " invalid
        printf "Percentage: %.2f%%\n", (invalid/total)*100
    }' "$1"
}

# Analyze illegitimate requests per week
analyze_trends() {
    echo "=== Illegitimate Requests Trends ==="
    awk -v valid="$VALID_METHODS" '
    {
        cmd="date -d \""$4"\" +%V"
        cmd | getline week
        close(cmd)
        total[week]++
        gsub(/["]/, "", $6)
        if ($6 !~ valid || $9 >= 400) invalid[week]++
    }
    END {
        for (w in total) {
            printf "Week %s: %.2f%% illegitimate\n", 
                   w, (invalid[w]/total[w])*100
        }
    }' "$1"
}

# Resolve IPs making illegitimate requests
analyze_ips() {
    echo "=== IP Resolution for Illegitimate Requests ==="
    awk -v valid="$VALID_METHODS" '
    {
        gsub(/["]/, "", $6)
        if ($6 !~ valid || $9 >= 400) {
            if (!seen[$1]++) {
                cmd="host " $1 " 2>/dev/null || echo \"" $1 " (Unresolved)\""
                cmd | getline hostname
                close(cmd)
                print $1 ": " hostname
            }
        }
    }' "$1"
}

# Analyze external referrers
analyze_referrers() {
    echo "=== External Referrers Analysis ==="
    awk '
    {
        gsub(/["]/, "", $11)
        if ($11 != "-" && $11 !~ /^http:\/\/localhost/) {
            count[$11]++
        }
    }
    END {
        for (ref in count) {
            print count[ref] " " ref
        }
    }' "$1" | sort -rn | head -10
}

# Main execution
for file in $(get_input_files); do
    echo "Analyzing file: $file"
    echo "===================="
    
    [ ! -z "$DO_WEEKLY" ] && analyze_weekly "$file"
    [ ! -z "$DO_METHODS" ] && analyze_methods "$file"
    [ ! -z "$DO_ILLEGITIMATE" ] && analyze_illegitimate_methods "$file"
    [ ! -z "$DO_TRENDS" ] && analyze_trends "$file"
    [ ! -z "$DO_RESOLVE" ] && analyze_ips "$file"
    [ ! -z "$DO_REFERRERS" ] && analyze_referrers "$file"
    
    echo -e "\n"
done
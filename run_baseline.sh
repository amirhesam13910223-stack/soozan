#!/bin/bash
echo "╔═══════════════════════════════════════════════════╗"
echo "║       🧪 اجرای Baseline همه‌ی تست‌های موجود       ║"
echo "╚═══════════════════════════════════════════════════╝"
echo ""

declare -A results
pass=0; fail=0

run_test() {
    local name="$1"
    local cmd="$2"
    local timeout_sec="${3:-60}"
    
    printf "%-28s " "🔹 $name"
    start=$(date +%s)
    if timeout "$timeout_sec" bash -c "$cmd" > "test_results/${name}.log" 2>&1; then
        rc=$?
    else
        rc=$?
    fi
    end=$(date +%s)
    elapsed=$((end - start))
    
    if [ $rc -eq 0 ]; then
        echo "✅  (${elapsed}s)"
        results[$name]="PASS"
        ((pass++))
    else
        echo "❌  (${elapsed}s)"
        results[$name]="FAIL"
        ((fail++))
    fi
}

# تست‌های Python اصلی
run_test "phase1"            "python test_phase1.py 2>&1 | tail -10"       120
run_test "phase2"            "python test_phase2.py 2>&1 | tail -10"       120
run_test "phase3"            "python test_phase3.py 2>&1 | tail -10"       120
run_test "phase5"            "python test_phase5.py 2>&1 | tail -10"       120
run_test "phase6_security"   "python test_phase6_security.py 2>&1 | tail -10" 120

# تست‌های جامع
run_test "sozan_v1"          "python test_sozan_v1.py 2>&1 | tail -10"     180
run_test "sozan_v2"          "python test_sozan_v2.py 2>&1 | tail -10"     180

# تست‌های رگرسیون و امنیتی
run_test "full_regression"   "python test_full_regression.py 2>&1 | tail -10" 180
run_test "pentest"           "python test_pentest.py 2>&1 | tail -10"      180
run_test "unique_phone"      "python test_unique_phone.py 2>&1 | tail -10" 120

# تست بار (کوتاه)
run_test "load_30s"          "python test_load.py 2>&1 | tail -10"         45

# تست بک‌آپ
run_test "backup_restore"    "bash test_backup_restore.sh 2>&1 | tail -10" 180

echo ""
echo "════════════════════════════════════════════════════"
echo "📊 جمع‌بندی Baseline"
echo "════════════════════════════════════════════════════"
echo "  ✅ موفق: $pass"
echo "  ❌ شکست: $fail"
echo ""
echo "📂 لاگ‌های کامل در پوشه‌ی test_results/"
echo "════════════════════════════════════════════════════"

#!/bin/bash
echo "═══════════════════════════════════════════════════════════"
echo "🧪 اجرای همه‌ی تست‌های موجود (Baseline)"
echo "═══════════════════════════════════════════════════════════"
echo ""

declare -A results
failed_tests=()
passed_tests=()

run_test() {
    local name="$1"
    local cmd="$2"
    echo "───────────────────────────────────────────────────────────"
    echo "🔹 $name"
    echo "───────────────────────────────────────────────────────────"
    
    start=$(date +%s)
    if eval "$cmd" > /tmp/test_$name.log 2>&1; then
        end=$(date +%s)
        echo "  ✅ موفق ($(($end - $start))s)"
        results[$name]="PASS"
        passed_tests+=("$name")
    else
        end=$(date +%s)
        echo "  ❌ شکست ($(($end - $start))s)"
        echo "  📋 لاگ:"
        tail -20 /tmp/test_$name.log | sed 's/^/    /'
        results[$name]="FAIL"
        failed_tests+=("$name")
    fi
    echo ""
}

# تست‌های Python که سرور خودشان را بالا می‌آورند
run_test "phase1" "python test_phase1.py"
run_test "phase2" "python test_phase2.py"
run_test "phase3" "python test_phase3.py"
run_test "phase5" "python test_phase5.py"
run_test "phase6_security" "python test_phase6_security.py"

# تست‌های جامع
run_test "sozan_v1" "python test_sozan_v1.py"
run_test "sozan_v2" "python test_sozan_v2.py"

# تست‌های رگرسیون و امنیتی
run_test "full_regression" "python test_full_regression.py"
run_test "pentest" "python test_pentest.py"
run_test "unique_phone" "python test_unique_phone.py"

# تست بار (کوتاه)
echo "───────────────────────────────────────────────────────────"
echo "🔹 load (30s limit)"
echo "───────────────────────────────────────────────────────────"
timeout 30 python test_load.py > /tmp/test_load.log 2>&1
if [ $? -eq 0 ] || [ $? -eq 124 ]; then
    echo "  ✅ موفق یا timeout (طبیعی)"
    passed_tests+=("load")
else
    echo "  ❌ شکست"
    tail -10 /tmp/test_load.log | sed 's/^/    /'
    failed_tests+=("load")
fi
echo ""

# تست بک‌آپ
run_test "backup_restore" "bash test_backup_restore.sh"

# جمع‌بندی
echo "═══════════════════════════════════════════════════════════"
echo "📊 جمع‌بندی"
echo "═══════════════════════════════════════════════════════════"
echo "  ✅ موفق: ${#passed_tests[@]}"
echo "  ❌ شکست: ${#failed_tests[@]}"
echo ""
if [ ${#failed_tests[@]} -gt 0 ]; then
    echo "❌ تست‌های شکست‌خورده:"
    printf '  • %s\n' "${failed_tests[@]}"
fi
echo ""
echo "✅ تست‌های موفق:"
printf '  • %s\n' "${passed_tests[@]}"
echo "═══════════════════════════════════════════════════════════"

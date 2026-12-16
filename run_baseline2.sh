#!/bin/bash
mkdir -p test_results
pass=0; fail=0
run_test() {
    local name="$1" cmd="$2" t="${3:-120}"
    printf "%-24s " "🔹 $name"
    timeout "$t" bash -c "$cmd" > "test_results/${name}.log" 2>&1
    rc=$?
    if [ $rc -eq 0 ]; then echo "✅ rc=0"; pass=$((pass+1));
    else echo "❌ rc=$rc"; fail=$((fail+1)); fi
}
run_test phase1          "python test_phase1.py"          120
run_test phase2          "python test_phase2.py"          120
run_test phase3          "python test_phase3.py"          120
run_test phase5          "python test_phase5.py"          120
run_test phase6_security "python test_phase6_security.py" 150
run_test sozan_v1        "python test_sozan_v1.py"        180
run_test sozan_v2        "python test_sozan_v2.py"        180
run_test full_regression "python test_full_regression.py" 180
run_test pentest         "python test_pentest.py"         180
run_test load_30s        "python test_load.py"            45
run_test backup_restore  "bash test_backup_restore.sh"    180
echo "─── unique_phone (نیاز به سرور روشن) ───"
SOOZAN_DEV_MODE=1 bash run.sh >> ~/fg.log 2>&1 &
sleep 4
run_test unique_phone    "python test_unique_phone.py"    120
pkill -9 -f "python.*app.py" 2>/dev/null
echo "════ موفق=$pass شکست=$fail ════"

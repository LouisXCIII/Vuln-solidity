# run5.sh CHAIN SHA LO HI TAG [LEAVE_OUT]   fetch + compile + rule
cd /home/user/work; export ROOT=/home/user/round5/$1
python3 bin/fetch5.py "$@" && TAG=r5$5_ python3 bin/jobs.py h5$5.cand r5$5.jobs && seq 0 11 | xargs -P 3 -I{} sh -c "timeout 900 node --no-warnings bin/compile_worker.js r5$5.jobs ast {} 12 2>/dev/null"
python3 bin/v17scan.py v17r5$5.json r5$5.jobs

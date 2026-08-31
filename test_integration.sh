#!/bin/bash
set -e
cd /home/claude/secure-chat
rm -f fifo_sumo fifo_monk fifo_alice fifo_dup
mkfifo fifo_sumo fifo_monk fifo_alice fifo_dup
rm -f out_sumo.log out_monk.log out_alice.log out_dup.log
rm -f received_*

# start clients reading from their fifo, keep fifo open by holding a writer fd
./client 127.0.0.1 6000 < fifo_sumo  > out_sumo.log  2>&1 &
CPID_SUMO=$!
exec 3>fifo_sumo

./client 127.0.0.1 6000 < fifo_monk  > out_monk.log  2>&1 &
CPID_MONK=$!
exec 4>fifo_monk

./client 127.0.0.1 6000 < fifo_alice > out_alice.log 2>&1 &
CPID_ALICE=$!
exec 5>fifo_alice

# a 4th, never-yet-registered client used purely to test duplicate rejection
./client 127.0.0.1 6000 < fifo_dup   > out_dup.log   2>&1 &
CPID_DUP=$!
exec 6>fifo_dup

sleep 0.3

echo "--- registering three clients (sumo, monk, alice) ---"
echo "REGISTER sumo KEY 7f3a9c"   >&3
echo "REGISTER monk KEY beef01"  >&4
echo "REGISTER alice KEY c0ffee" >&5
sleep 0.3

echo "--- duplicate username rejected (fresh unregistered client tries 'sumo') ---"
echo "REGISTER sumo KEY 111111" >&6
sleep 0.2

echo "--- LIST ---"
echo "LIST" >&3
sleep 0.2

echo "--- sumo -> monk chat message ---"
echo "SEND TO monk: Hello, There!" >&3
sleep 0.2

echo "--- monk -> alice chat message ---"
echo "SEND TO alice: hi alice, this is monk" >&4
sleep 0.2

echo "--- SEND to offline user ---"
echo "SEND TO ghost: are you there?" >&3
sleep 0.2

echo "--- malformed command ---"
echo "SEND monk Hello" >&3
sleep 0.1
echo "BLAHBLAH" >&3
sleep 0.2

echo "--- file transfer: sumo sends notes.txt to monk (relative path) ---"
echo "hello from sumo" > notes.txt
echo "line two of the file" >> notes.txt
echo "SENDFILE TO monk: notes.txt" >&3
sleep 0.3

echo "--- file transfer: alice sends notes.txt to sumo (full path) ---"
echo "SENDFILE TO sumo: $(pwd)/notes.txt" >&5
sleep 0.3

echo "--- file transfer errors: missing file, wrong extension, oversized ---"
echo "SENDFILE TO monk: missing.txt" >&3
sleep 0.1
echo "hi" > report.pdf
echo "SENDFILE TO monk: report.pdf" >&3
sleep 0.1
head -c 2000000 /dev/urandom | base64 > big.txt
echo "SENDFILE TO monk: big.txt" >&3
sleep 0.3

echo "--- QUIT sumo, then alice sends to sumo (should be rejected as offline) ---"
echo "QUIT" >&3
sleep 0.3
echo "SEND TO sumo: are you still there?" >&5
sleep 0.3

echo "--- cleanup ---"
echo "QUIT" >&4
echo "QUIT" >&5
sleep 0.3

exec 3>&- 4>&- 5>&- 6>&-
sleep 0.3
kill $CPID_SUMO $CPID_MONK $CPID_ALICE $CPID_DUP 2>/dev/null || true

echo "DONE"

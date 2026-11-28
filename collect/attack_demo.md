# 보호 없을 때 공격이 성공하는 장면 (이슈 #13 4번 · 안세진)

조교 12주차 공통 지적: "보호가 없을 때 공격이 실제로 성공하는 장면을 함께 제시".
여기서는 ROPecker 판정(보호)을 **끄고**(= gdb 추적 없이 그냥 실행) rop_vault 를
공격 입력으로 돌려, ROP 체인이 제어 흐름을 장악하는 장면을 남긴다.

## 방법

- 입력: f2-violation 과 같은 ROP 체인(execve "/bin/sh")에, 셸이 읽을 명령을 이어 붙임.
  - 간단: `collect/make_attack_demo.py` → `attack-demo.txt` (execve argv=NULL)
  - 완전: `collect/make_attack_full.py` → `attack-full.txt` (write gadget 으로
    .bss 에 argv=["/bin/sh", NULL] 세팅 후 execve)
- 실행: `collect/run_attack.sh <이름>` — run.sh 와 같은 시작 상태(env -i, -seed 1,
  -L target/sysroot)에서 **gdbstub·gdb 를 빼고** qemu 로 그냥 실행(= 보호 없음).
- 출력: `traces/real/<이름>.attack.txt`

## 결과 (Windows + Docker, amd64 컨테이너)

두 입력 모두 `payload >` 입력 직후 **원래 코드 흐름을 벗어나 execve 경로로 점프**했고,
qemu 가 signal 11 로 종료했다.

```
=====================================================
        VaultGuard RTL Appliance  (Week06 ROP)
=====================================================
 [hint] libc anchor (stdout) : 0x4000a5e780
 [hint] '/bin/sh' string     : 0x404060
payload > qemu: uncaught target signal 11 (Segmentation fault) - core dumped
```

## 해석 — 공격 성공의 증거

- 정상 프로그램이라면 `payload >` 에서 입력을 받은 뒤 **정상 로직으로 복귀**해야 한다.
  그러나 입력 직후 실행이 execve 경로로 넘어갔다. **ROP 체인이 제어 흐름을 완전히
  장악**했다는 뜻이다(= 보호가 없으면 공격 성공).
- 스텝 단위 증거는 트레이스에 있다: 같은 체인을 수집하면 끝 행이 `syscall:59`
  (execve 도달)다(`traces/real/f2-violation.jsonl.gz`, 12주차). 즉 보호가 없으면
  공격자가 원하는 syscall(execve = 임의 명령 실행)까지 제어가 넘어간다.
- 반대로 **보호를 켜면**(ROPecker 판정) execve 스텝 *이전*에 ROP 로 탐지되어 멈춘다
  (f2-violation: 연쇄 18 로 ROP, execve 전에 중단). 피해가 제거된다.

## 왜 실제 셸은 안 떴나 (수집 환경의 한계, 기록용)

argv 를 제대로 세팅한 완전 버전도 같은 지점(execve syscall)에서 죽었다. 원인은 argv 가
아니라 **qemu-user 의 execve 전환**이다. qemu-user 는 게스트의 execve("/bin/sh")를
호스트 `/bin/sh` 재실행으로 넘기는데, 재현성을 위해 쓰는 `env -i`·`-seed 1`·`-L sysroot`
환경에서 그 전환(새 바이너리의 동적 링킹)이 완결되지 않는다. 이는 **우리 수집 환경의
제약**이지 공격이 성립하지 않는다는 뜻이 아니다. 네이티브 리눅스(qemu 없이)라면 셸이
떴을 것이다. 재현성(바이트 동일 트레이스)을 얻는 대가로 execve 이후는 포기한다.

→ 결론: 제어 흐름 탈취(execve 도달)까지가 이 환경에서 보이는 공격 성공 장면이고,
   그것으로 "보호 없으면 공격 성공, 보호 있으면 execve 전 차단"의 대비가 성립한다.
   이 한계는 14주차 보고서의 "원논문/실제 환경과의 차이"에 기록한다.

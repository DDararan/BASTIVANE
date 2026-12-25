# BASTIVANE(바스티베인) 서비스 설치 안내

> **실제 리눅스/AIX 장비에서는 아직 시험하지 않았다.** AIX 명령 옵션은 IBM AIX 7.3 문서로 확인했다. 시험 서버에서 먼저 확인한다.
> 로그를 읽고 판정하는 모의 프로그램이며, 실제 접속을 차단하지는 않는다.

| | 리눅스 (systemd) | AIX (SRC) |
|---|---|---|
| 등록 파일 | `linux/bastivane.service` | `aix/register_src.sh` |
| 프로그램 | `/opt/bastivane` | `/opt/bastivane` |
| 로그, 상태 | `/var/lib/bastivane` | `/var/bastivane` |
| 실행 계정 | `bastivane` (로그인 불가) | `bastivane` (직접 로그인 불가) |

## 공통 준비

1. Python 3.9 이상인지 확인한다. 추가 패키지는 필요 없다.
   ```
   python3 --version
   ```
2. 프로젝트 폴더를 서버로 복사한다. Windows에서 옮길 때는 줄바꿈이 CRLF로 바뀌지 않도록 바이너리(또는 tar)로 전송한다.
3. 복사한 폴더에서 판단 엔진을 먼저 시험한다. 마지막 줄이 `전체 결과: PASS`여야 한다.
   ```
   python3 -B run_test.py
   ```

이후 명령은 **복사한 프로젝트 폴더에서 root로** 실행한다.

## 리눅스: 설치

RHEL 8처럼 기본 Python이 3.9보다 낮으면 상위 버전을 설치하고, 서비스 파일의 `ExecStart` 경로를 그에 맞게 고친다.

```
useradd --system --user-group --no-create-home --home-dir /var/lib/bastivane --shell /sbin/nologin bastivane
mkdir -p /opt/bastivane
cp attack_sim.py bastivane*.py offline.py /opt/bastivane/
mkdir -p /opt/bastivane/turrets
cp turrets/*.py turrets/registry.json /opt/bastivane/turrets/
chown -R root:root /opt/bastivane
chmod 755 /opt/bastivane /opt/bastivane/turrets
chmod 644 /opt/bastivane/*.py /opt/bastivane/turrets/*

cp deploy/linux/bastivane.service /etc/systemd/system/
chmod 644 /etc/systemd/system/bastivane.service
systemd-analyze verify /etc/systemd/system/bastivane.service
systemctl daemon-reload
systemctl enable --now bastivane
systemctl status bastivane
```

`/var/lib/bastivane`은 systemd가 만든다. nologin 경로가 다르면(`/usr/sbin/nologin`) 맞게 바꾼다.

### 리눅스: 동작 확인

```
runuser -u bastivane -- python3 -B /opt/bastivane/attack_sim.py disguised --now --data-dir /var/lib/bastivane
tail -20 /var/lib/bastivane/defense.log      # BLOCK이 보여야 한다

systemctl kill -s KILL bastivane             # 강제 종료
sleep 7; systemctl status bastivane          # 다시 active
tail -1 /var/lib/bastivane/defense.log       # "잠긴 계정: admin01"
```

### 리눅스: 운영

```
systemctl stop bastivane
systemctl start bastivane
journalctl -u bastivane -n 50

# 계정 잠금 해제
systemctl stop bastivane
runuser -u bastivane -- python3 -B /opt/bastivane/bastivane.py --data-dir /var/lib/bastivane --unlock admin01
systemctl start bastivane
```

### 리눅스: 제거

```
systemctl disable --now bastivane
rm /etc/systemd/system/bastivane.service
systemctl daemon-reload
```

프로그램(`/opt/bastivane`), 로그(`/var/lib/bastivane`), 계정(`userdel bastivane`)은 필요 없을 때 따로 지운다.

## AIX: 설치

Python은 보통 `/usr/bin/python3`(IBM 설치 패키지) 또는 `/opt/freeware/bin/python3`(AIX Toolbox)에 있다. 설치 여부는 `lslpp -L | grep -i python3`로 확인한다.

```
mkdir -p /opt/bastivane
cp attack_sim.py bastivane*.py offline.py /opt/bastivane/
mkdir -p /opt/bastivane/turrets
cp turrets/*.py turrets/registry.json /opt/bastivane/turrets/
chown -R root:system /opt/bastivane
chmod 755 /opt/bastivane /opt/bastivane/turrets
chmod 644 /opt/bastivane/*.py /opt/bastivane/turrets/*

sh deploy/aix/register_src.sh
# Toolbox Python을 쓸 때: PYTHON=/opt/freeware/bin/python3 sh deploy/aix/register_src.sh

startsrc -s bastivane
lssrc -s bastivane                           # active
```

스크립트가 하는 일: 전용 그룹과 계정 생성, `/var/bastivane` 생성, `mkssys`로 SRC 등록, `/etc/inittab`에 부팅 시 시작 항목 추가. 시작은 하지 않는다.

### AIX: 동작 확인

아래의 Python 경로는 등록할 때 쓴 경로로 맞춘다.

```
su bastivane -c "/usr/bin/python3 -B /opt/bastivane/attack_sim.py disguised --now --data-dir /var/bastivane"
tail -20 /var/bastivane/defense.log          # BLOCK이 보여야 한다

lssrc -s bastivane                           # PID 확인
kill -9 <PID>                                # 강제 종료
lssrc -s bastivane                           # 새 PID로 active
tail -1 /var/bastivane/defense.log           # "잠긴 계정: admin01"
```

20초 안에 두 번을 넘게 비정상 종료되면 SRC가 재시작을 멈춘다. 이때는 `/var/bastivane/stderr.log`를 확인하고 `startsrc`로 다시 켠다.

### AIX: 운영

```
stopsrc -s bastivane                         # 정상 종료 (SIGTERM)
startsrc -s bastivane

# 계정 잠금 해제
stopsrc -s bastivane
lssrc -s bastivane                           # inoperative가 될 때까지 확인
su bastivane -c "/usr/bin/python3 -B /opt/bastivane/bastivane.py --data-dir /var/bastivane --unlock admin01"
startsrc -s bastivane
```

### AIX: 제거

```
stopsrc -s bastivane
lssrc -s bastivane                           # inoperative가 될 때까지 확인
rmssys -s bastivane
rmitab bastivane
```

프로그램, 로그, 계정(`rmuser -p bastivane`, `rmgroup bastivane`)은 필요 없을 때 따로 지운다.

## 시작되지 않을 때

| 증상 | 원인과 조치 |
|---|---|
| `상태 파일이 손상되어 시작하지 않습니다` | 잠금이 풀린 채 켜지는 것을 막은 것이다. `state.json`을 백업에서 복구한다. 지우면 **계정 잠금과 누적 조회량이 초기화**되고 `events.log`를 처음부터 다시 판정한다. |
| `이미 실행 중입니다` | 같은 데이터 폴더를 쓰는 프로세스가 있다. |
| `PermissionError` | 데이터 폴더의 파일을 root로 만든 경우다. 소유자를 `bastivane`으로 바꾼다. |
| 한글이 깨짐 | 로그는 UTF-8이다. 터미널 인코딩을 UTF-8로 맞춘다. |

## 운영 시 주의

- 요새 서버 아래에 포탑 프로세스 7개가 함께 뜬다. 켜지면 `defense.log`에 `포탑 ... 가동`이 7줄 남는다. 포탑은 요새가 관리하므로 따로 등록하지 않는다.
- **`/opt/bastivane/turrets`는 root만 쓸 수 있어야 한다.** 새 포탑은 파일을 복사한 뒤 마지막에 `registry.json`을 바꾸면 재시작 없이 적용된다.
- 서버 시계를 내부 시각 서버(NTP)와 맞춘다. 이벤트 시각과 5분 넘게 다르면 민감 요청이 모두 보류된다. 로그를 보내는 서버와 시간대도 같아야 한다.
- 서비스 등록에 시험용 옵션 `--sim-clock`을 넣지 않는다.
- `defense.log`는 이름을 바꿔 순환해도 된다. 다음 기록 때 새 파일이 만들어진다.
- `events.log`를 비우거나 교체하면 변조 의심 경고가 남고 처음부터 다시 읽는다.
- 리눅스 서비스는 `PrivateNetwork=yes`로 네트워크를 OS 수준에서도 막는다. 나중에 내부 sLLM을 네트워크로 호출하려면 이 설정과 `offline.py`를 함께 조정해야 한다. AIX 등록에는 이런 OS 수준 차단이 없고 `offline.py`만 적용된다.

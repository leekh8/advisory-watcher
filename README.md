# advisory-watcher

KISA 보호나라 보안공지, Fortinet PSIRT(IR Advisories), CISA KEV(실제 악용이 확인된 취약점 목록)를 매일 수집해 **새 권고문만** 알리는 수집기. **Python 표준 라이브러리만 사용**.

## 동작

```mermaid
flowchart LR
  A[피드 가져오기<br/>재시도, 5MB 제한] --> B[파싱<br/>RSS, KEV JSON]
  B --> C[SQLite 적재<br/>UNIQUE 로 중복 제거]
  C --> D[미발송분 알림<br/>GitHub 이슈, 메일, 콘솔]
```

- **새 항목만 알림**: `UNIQUE(source, entry_id)` 로 이미 수집한 항목은 건너뜀
- **CVE 번호 추출**: 제목과 본문에서 `CVE-YYYY-NNNN` 형식을 찾아 대문자로 함께 저장. 앞뒤가 숫자나 글자로 이어지면(`CVE-2026-12345678` 의 앞 7자리 등) 잘라 읽지 않음
- **소스별로 따로 처리**: 한 소스에서 오류가 나도 `scan_log` 에 기록하고 나머지 소스는 계속 처리
- **빈 피드는 오류**: RSS 항목이 0건이거나 KEV 항목의 `dateAdded` 를 하나도 읽지 못하면 소스 오류(종료 코드 3). 피드가 깨져도 "새 글 없음"으로 지나가지 않게 하기 위함
- **KEV 등재 표시**: KISA, Fortinet 권고문의 CVE 가 KEV 목록 전체(2026-12-23 기준 1,863건)에 있으면 `KEV 등재` 표시. 이슈 제목과 메일 제목에 건수
  - 새로 받은 목록이 지난 목록의 90% 보다 작으면 잘린 응답으로 보고 지난 목록을 유지
- **관심 키워드 표시**: `ADVISORY_KEYWORDS` 에 적은 제품명이나 CVE 가 제목에 있으면 `관심` 표시. 알림에서 빼지 않고 표시만 함
- **캐시를 잃어도 중복 알림 방지**: 이슈 본문에 올린 권고문 ID 를 HTML 주석으로 남기고, DB 가 비어 있으면 그 기록과 대조
- **보내지 못한 알림은 큐에 남김**: 다음 실행에서 다시 보냄
- **알림 채널 2개**: GitHub 이슈, Gmail SMTP. Actions 에서는 Secrets 없이 기본 토큰으로 이슈를 올림
- **무인 실행 점검**: `--require-notify` 를 주면 켜진 채널이 없을 때 오류로 끝남
- **seed 는 `--seed` 를 줄 때만**: DB가 비어 있다는 이유만으로 첫 실행으로 보지 않음
- **피드는 외부 입력으로 처리**
  - 응답 5MB 제한, DOCTYPE 과 ENTITY 선언 거절
  - 이슈 본문의 제목은 마크다운 이스케이프, @멘션과 자동 링크가 작동하지 않게 처리
  - 링크는 http(s) 만 걸고, 사용자 정보가 든 주소와 `&` 문자 참조는 막음
  - 로그에 찍는 제목은 줄바꿈 제거 (Actions 워크플로 명령 주입 방지)

## 사용

```bash
python watcher.py                  # 수집 + 미발송분 알림
python watcher.py --no-mail        # 수집만
python watcher.py --list 10        # 최근 수집분 조회
python watcher.py --pending        # 아직 못 보낸 권고문 조회
python watcher.py --require-notify # 무인 실행. 켜진 채널이 없으면 오류 (옛 이름 --require-mail)
python watcher.py --seed           # 첫 설치. 수집분을 알림 없이 적재만
```

테스트:

```bash
python -m unittest discover -s tests -v
```

### 알림 설정

- 메일: `.env.example` 을 `.env` 로 복사하고 Gmail 앱 비밀번호 입력
- GitHub 이슈: `ADVISORY_ISSUE_REPO=owner/repo` 와 `GITHUB_TOKEN` 을 **둘 다** 설정해야 켜짐
  - 토큰만으로 켜지 않는 이유: 토큰이 있는 셸에서 손으로 실행했을 때 다른 저장소에 이슈가 생기는 것을 막기 위해
  - 본문이 65,536자를 넘으면 여러 이슈로 나눠 올리고, 올라간 묶음부터 큐에서 뺌
- 관심 키워드: `ADVISORY_KEYWORDS=FortiOS,FortiGate,Ivanti` (쉼표 구분, 대소문자 무시, 최대 50개, 하나에 50자까지)
  - Actions 에서는 저장소 Settings > Variables 의 `ADVISORY_KEYWORDS` 를 읽음. 없으면 표시 없이 동작
- 기록 대조 작성자: `ADVISORY_ISSUE_AUTHOR` (기본 `github-actions[bot]`). 손으로 돌려 본인 계정으로 이슈를 올렸다면 그 계정 이름

### 캐시 밖 기록 (이슈 표식)

DB 는 Actions 캐시에만 있다. 캐시가 지워지면 피드에 아직 보이는 권고문이 다시 알림으로 나간다. 이를 막으려고 이슈 본문 끝에 올린 권고문의 ID 를 남긴다. 화면에는 보이지 않는다.

```
<!-- advisory-watcher:ids KISA/71234 FORTINET/FG-IR-26-001 KEV/CVE-2026-1234 -->
```

- DB 가 비어 있고 `--seed` 가 아니면 최근 120일 안에 갱신된 이슈를 최대 1,000건 읽어 `recovered_ids` 에 저장
- 매 실행에서 `recovered_ids` 에 있는 미발송 권고문을 이미 알린 것으로 표시. 상태를 잃은 회차에 실패한 소스가 다음 회차에 돌아와도 다시 보내지 않기 위함
- `--no-mail` 이어도 기록은 읽음. 보내지 않고 표시만 바로잡으며, 건너뛰면 다음 회차는 DB 가 비어 있지 않아 대조할 기회가 없음
- 정해진 작성자(`ADVISORY_ISSUE_AUTHOR`)가 올린 이슈만 읽음(API 의 `creator` 로 거르고 응답에서 한 번 더 확인). 공개 저장소는 누구나 이슈를 열 수 있으므로, 남이 표식을 넣어 특정 권고문의 알림을 막지 못하게 하기 위함. 풀 리퀘스트는 제외
  - 봇 이슈 본문은 저장소 쓰기 권한이 있는 사람만 고칠 수 있음. 그 권한까지 믿는 구조
- ID 에 `-->` 처럼 주석을 닫을 수 있는 문자가 있으면 기록하지 않음. 그 권고문은 캐시를 잃으면 다시 나감
- 이슈를 읽지 못하면(채널 꺼짐, API 오류) 전부 알림. 중복은 되돌릴 수 있지만 누락은 되돌릴 수 없어서
- 이 기능 이전에 올라간 이슈(#1 ~ #13)에는 기록이 없음

채널 결과에 따른 처리:

| 메일 | 이슈 | 큐 | 종료 코드 |
|---|---|---|---|
| 꺼짐 | 성공 | 빠짐 | 0 |
| 실패 | 성공 | 빠짐 | 4 (실패한 채널을 알림) |
| 실패 | 실패 | 남음 | 4 |
| 꺼짐 | 꺼짐 | 남음 | `--require-notify` 면 5, 아니면 0 |

### 미발송 큐

알림 대상은 이번 실행에서 새로 수집한 것이 아니라 **아직 못 보낸 것 전부**(`advisories.notified = 0`)다. 발송에 성공해야 큐에서 빠진다.

이전에는 그 실행에서 INSERT 한 행만 알렸다. 발송에 실패한 권고문은 다음 실행에서 UNIQUE 제약에 걸려 새 항목이 아니게 되고, 알림 대상에서도 빠졌다. 2026-09-17 기준으로 메일 설정이 없는 CI가 10일 동안 성공으로 표시되는 사이 권고문 18건의 알림이 누락됐다.

한 번에 최대 200건(`MAX_PENDING`)을 보내고 나머지는 다음 실행으로 넘긴다. 오래 멈췄다가 다시 돌 때 권고문 수백 건이 알림 한 건에 몰리지 않게 하기 위해서다.

### 종료 코드

| 코드 | 의미 |
|---|---|
| 0 | 정상 (새 항목 없음, 또는 처리와 발송 완료) |
| 3 | 소스 오류: 가져오기나 파싱 실패, RSS 항목 0건, 또는 한 소스의 **모든 항목에서 `entry_id` 추출 실패**(링크 형식 변경 등). 다른 소스는 정상 처리했을 수 있음 |
| 4 | 켜진 채널 중 발송 실패가 있음. 어느 채널로도 못 보낸 권고문은 큐에 남아 다음 실행에서 다시 보냄 |
| 5 | 보낼 권고문이 있는데 켜진 채널이 없음. `--require-notify` 일 때만 반환. 손으로 실행하면 콘솔에서 보이므로 0 |

- 여러 개가 겹치면 **3을 먼저** 반환한다. 소스 오류와 채널 실패가 같은 실행에서 나면 3이고, 실패한 채널은 로그의 `[notify] 실패한 채널` 줄에서 확인한다
- 무인 실행(CI, cron)에서는 `--require-notify` 를 준다. 콘솔 출력은 사람이 볼 때만 알림 역할을 한다

## 정기 실행

```bash
# Linux cron, 매일 09:00
0 9 * * * cd /path/to/advisory-watcher && mkdir -p data && python watcher.py --require-notify >> data/cron.log 2>&1
```

```powershell
# Windows 작업 스케줄러
schtasks /Create /TN advisory-watcher /SC DAILY /ST 09:00 `
  /TR "python C:\path\to\advisory-watcher\watcher.py --require-notify"
```

### GitHub Actions

- `.github/workflows/watch.yml` 이 매일 00:47 UTC(09:47 KST)에 실행
  - 정각을 피한 이유: 공식 문서에 "High load times include the start of every hour", "some queued jobs may be dropped" 라고 적혀 있다. 정각에는 늦어지거나 그날 실행이 빠질 수 있다
- 수집 DB 는 Actions 캐시에 저장. 캐시를 잃으면 이슈 표식으로 이미 알린 것을 되찾음
- 액션은 태그가 아니라 커밋 SHA 로 고정. `checkout` 은 `persist-credentials: false` 로 토큰을 `.git/config` 에 남기지 않음. 작업 시간 상한 15분
- `.github/workflows/test.yml` 이 push(master)와 풀 리퀘스트에서 Python 3.10, 3.12 로 테스트 실행
- 새 권고문은 이 저장소의 이슈로 올라감(`issues: write`). 저장소를 Watch 하면 Gmail 설정 없이도 GitHub 알림 메일로 받음
- 2026-11-12 ~ 12-07 예약 실행 25회가 모두 실패했다(12-03 은 실행 기록 없음). 메일로만 알리던 때라 Secrets 가 없어 종료 코드 5로 끝났고, 권고문은 큐에 남아 있었다. 이 일로 GitHub 이슈 채널을 넣었고, 12-08 첫 실행에서 밀린 105건이 이슈 #1 로 올라갔다

### 운영하며 겪은 문제 3가지

> **1. 공개 저장소에서 60일 동안 활동이 없으면 예약 워크플로가 자동으로 꺼진다**
>
> 공식 문서: "In a public repository, scheduled workflows are automatically disabled when no repository activity has occurred in 60 days."
>
> 마지막 커밋이 2026-08-20, 마지막 실행이 10-20 이었고 11-10 에 확인한 상태는 `disabled_inactivity` 였다. **21일 동안 수집한 권고문이 0건**이었다. 워크플로가 아예 실행되지 않아 실패 표시도 없었다.
>
> 다시 켜는 방법은 2가지다. cron 값을 바꾸지 않는 일반 커밋으로는 켜지지 않는다.
> - **cron 값을 바꾸는 커밋**: "if a user with write permissions to the repository makes a commit that changes the `cron` schedule on the workflow, the workflow will be reactivated"
> - Actions 화면의 Enable workflow, 또는 `gh workflow enable "Advisory watch"`

> **2. 캐시에서 DB 를 복원하지 못하면 빈 DB 로 시작한다**
>
> 1번 때문에 예약이 멈춘 사이 캐시도 쓰이지 않아 지워졌다. 11-10 에 다시 켠 첫 실행에서 `Cache not found for input keys: advisory-db-` 가 찍히고 빈 DB 로 시작했다.
>
> 당시 코드는 DB 가 비어 있으면 첫 실행으로 보고 seed 모드로 처리했다. 수집한 60건을 알림 없이 `notified=1` 로 기록해 **21일 치 권고문의 알림이 누락됐다.** 예약이 멈춘 것은 보였지만, 다시 켠 실행이 알림을 건너뛴 것은 보이지 않았다.
>
> 지금은 `--seed` 를 줄 때만 seed 모드로 처리한다. 일반 실행에서 DB 가 비어 있으면 수집분을 모두 미발송으로 두고 경고를 찍는다. 한 번에 보내는 양은 `MAX_PENDING`(200건)이 제한한다.
>
> 2026-12-23 부터 캐시가 지워지면 이슈 표식과 대조해 이미 알린 권고문을 다시 보내지 않는다(위 캐시 밖 기록 참고).
>
> 남은 일: 피드에서 이미 빠진 미발송 항목(RSS 노출 범위 밖, KEV 14일 밖)은 여전히 되살리지 못한다. 미발송 큐는 DB 에만 있기 때문이다.

> **3. 워크플로 상태가 `active` 여도 예약 실행이 빠질 수 있다**
>
> 11-10 에 cron 을 바꿔 `disabled_inactivity` 를 `active` 로 되돌렸는데, 11-11 예약이 **예정 시각에서 다섯 시간이 지나도 실행되지 않았다.** API 로 본 상태는 `state=active`, `archived=false`, `disabled=false` 였고, 같은 커밋으로 손으로 실행한 2건은 모두 성공했다. 공식 문서의 "some queued jobs may be dropped" 에 해당한다.
>
> **점검은 `active` 여부가 아니라 오늘 예약 실행 기록이 있는지로 한다.**
>
> ```bash
> gh run list --limit 5 --json event,createdAt,conclusion
> ```
>
> `event` 가 `schedule` 인 기록이 있는지 본다. `active` 만 보면 예약이 빠진 것을 놓친다.

## 구조

```
watcher.py        # 가져오기, 파싱, 적재, 알림 순서 제어 + CLI
notify.py         # Gmail SMTP (STARTTLS 587), plain + HTML
notify_github.py  # GitHub 이슈 채널, 마크다운 이스케이프, Job Summary 표, 이슈 표식 기록과 대조
data/             # advisories.db (자동 생성, 커밋 제외)
.env.example      # 메일 설정 템플릿
```

| 테이블 | 역할 |
|---|---|
| `advisories` | 권고문 (source, entry_id UNIQUE, title, url, published, cves, notified) |
| `scan_log` | 실행 기록 (소스별 fetched, new, **skipped**, error). `skipped` 는 고유 ID 를 추출하지 못한 항목 수이고, 0보다 크면 추출 규칙을 점검한다 |
| `kev_catalog` | 마지막으로 받은 KEV 목록 전체의 CVE. KEV 를 못 받은 회차에는 지난 목록을 그대로 씀 |
| `recovered_ids` | 상태를 잃었을 때 이슈 표식에서 되찾은 (source, entry_id) |

## 소스 추가

`watcher.py` 의 `SOURCES` 에 항목을 추가하고, 피드 주소와 항목에서 고유 ID 를 추출하는 규칙을 지정한다. RSS 가 아니면 `parse` 에 `(raw, catalog)` 를 받는 파싱 함수를 준다(KEV 가 그 예). `catalog` 는 KEV 목록을 모으는 set 이라 다른 소스는 무시하면 된다.

```python
"NEWSRC": {
    "name": "표시 이름",
    "rss": "https://example.com/feed.xml",
    "entry_id": lambda item: item.get("link", ""),  # 고유 ID 추출 규칙
},
```

## 소스 메모

| 소스 | 주소 | 형식 | 고유 ID | 한 번에 보이는 항목 |
|---|---|---|---|---|
| KISA 보호나라 보안공지 | `https://www.boho.or.kr/kr/rss.do?bbsId=B0000133` | RSS | `nttId` | 10건 |
| Fortinet PSIRT | `https://filestore.fortinet.com/fortiguard/rss/ir.xml` | RSS | `FG-IR-YY-NNN` | 50건 |
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | JSON | `cveID` | 전체(2026-12-08 기준 1,815건, 1.9MB) 중 UTC 기준 오늘 포함 최근 14일 추가분 |

- RSS 는 보이는 항목 수가 정해져 있어서 **하루 1회 이상** 실행한다. KISA 는 하루 여러 건을 올리므로, 두 실행 사이에 10건을 넘게 올리면 하루 1회로도 앞의 것을 놓칠 수 있다
- KEV 는 전체 목록을 매번 주므로 최근 14일(`KEV_WINDOW_DAYS`) 추가분만 본다. 처음 켤 때 1,815건이 한꺼번에 큐에 쌓이지 않게 하기 위해서다. 예약이 14일 넘게 멈추면 그 사이 추가분은 놓친다
- KEV 링크는 CISA 항목에 개별 페이지가 없어 NVD 상세 페이지(`https://nvd.nist.gov/vuln/detail/<CVE>`)로 건다. 랜섬웨어 악용이 확인된 항목은 제목에 표시한다

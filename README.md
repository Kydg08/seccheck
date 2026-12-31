# seccheck

웹사이트와 백엔드 소스에 **알려진 취약점**이 있는지 자동으로 확인하는 프로그램입니다.
**검사만 합니다.** 고치거나, 실행하거나, 공격하지 않습니다.

- Python 3.11 이상만 있으면 됩니다. 추가로 설치할 패키지는 없습니다.
- **여러 언어**: JS/TS, Python, PHP, Java/Kotlin, Go, Ruby, C#(.NET), Rust(의존성만)
- **여러 사이트**: 주소나 폴더를 한 번에 여러 개 점검하고 전체 요약을 보여줍니다.

## 가장 쉬운 방법

### Windows: 설치 없이 실행

1. [Releases](https://github.com/Kydg08/seccheck/releases/latest)에서 `seccheck.exe`를 받아 더블클릭합니다.
2. 웹 주소를 입력하거나 폴더를 창에 끌어다 놓고 Enter를 누릅니다. 폴더를 exe 위에 바로 끌어다 놓아도 됩니다.

> 코드 서명이 없어 "Windows의 PC 보호" 창이 뜰 수 있습니다. 이 저장소의 Releases에서 받은 파일이 맞는지 확인한 뒤
> **추가 정보 → 실행**을 누르세요. PowerShell에서 `Get-FileHash seccheck.exe`로 나온 값을 Releases의 SHA-256과 비교하면 됩니다.

### Python으로 실행

1. [Python](https://www.python.org/downloads/) 3.11 이상을 설치합니다.
2. 이 저장소를 받아(초록색 **Code → Download ZIP**) 압축을 풉니다.
3. **Windows**는 `start.bat`, **macOS**는 `start.command`를 더블클릭합니다.
4. 웹 주소를 입력하거나 폴더를 창에 끌어다 놓고 Enter를 누릅니다.

취약점 DB는 없거나 오래됐을 때 자동으로 받고, 끝나면 보고서가 브라우저에서 열립니다.
보고서는 홈 폴더의 `seccheck-reports`에 쌓입니다. Windows에서는 폴더를 `start.bat` 위에 끌어다 놓아도 됩니다.

> macOS가 "확인되지 않은 개발자"라며 막으면 터미널에서 `sh start.command`로 실행하세요.

터미널에서도 주소나 폴더만 적으면 됩니다.

```bash
python -m seccheck 내사이트.example ./내프로젝트
```

## 자세한 사용법

```bash
# 1. 취약점 DB 받기 (처음 한 번, 이후 주 1회 권장. 약 320MB를 받음)
python -m seccheck update-db

# 2-1. 소스 폴더 점검
python -m seccheck code ./내프로젝트

# 2-2. 웹사이트 점검
python -m seccheck web https://내사이트.example

# 여러 개를 한 번에
python -m seccheck code ./프로젝트1 ./프로젝트2
python -m seccheck web 사이트1.example 사이트2.example
python -m seccheck web --list sites.txt      # 한 줄에 주소 하나, # 뒤는 메모

# 첫 화면 말고 다른 화면도 함께 점검
python -m seccheck web 사이트1.example --path /admin.html --path /login

# 본인 사이트라면 노출된 파일(.env, .git 등)까지 확인
python -m seccheck web https://내사이트.example --owned

# 보고서 저장
python -m seccheck code ./내프로젝트 --html report.html --json report.json
```

`pip install .` 을 하면 `python -m seccheck` 대신 `seccheck`로 실행할 수 있습니다.

## 무엇을 검사하나

| 종류 | 내용 | 결과 신뢰도 |
|---|---|---|
| 의존성 | 설치된 라이브러리 버전을 OSV 취약점 DB(CVE, GHSA, 악성 패키지)와 Packagist 권고 목록에 대조 | 확인됨 |
| 코드 | SQL 삽입, 명령 삽입, XSS, 안전하지 않은 역직렬화, TLS 검증 끔 등 | 의심, 사람이 확인 |
| 비밀키 | AWS, GitHub, Stripe, 디스코드, 구글 로그인, Supabase 등의 키와 비밀번호 (값은 가려서 표시) | 의심, 사람이 확인 |
| 웹 | 보안 헤더, 쿠키, HTTPS, 인증서, 오래된 JS 라이브러리. 사이트가 쓰는 기술(WordPress, Laravel, Django 등) 표시 | 확인됨 |

### 언어별 지원 범위

웹 점검은 사이트를 만든 언어와 상관없이 동작합니다. 소스 점검은 아래와 같습니다.

| 언어 | 읽는 의존성 파일 | 코드 규칙 |
|---|---|---|
| JS/TS | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `package.json`, HTML의 `<script src>` | O |
| Python | `requirements*.txt`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `pyproject.toml` | O (구문 분석) |
| PHP | `composer.lock`, `composer.json` | O |
| Java/Kotlin | `pom.xml`, `build.gradle(.kts)`, `gradle.lockfile`, `libs.versions.toml` | O |
| Go | `go.mod` | O |
| Ruby | `Gemfile.lock`, `Gemfile` | O |
| C#/.NET | `packages.lock.json`, `*.csproj`, `packages.config`, `Directory.Packages.props` | O |
| Rust | `Cargo.lock` | X |

## "검사만" 하기 위한 원칙

코드를 고칠 때도 아래 원칙을 지켜 주세요.

1. 대상 파일은 읽기만 한다. (검사 전후 해시가 같은지 테스트로 확인)
2. 대상 코드를 실행하거나 import 하지 않고, `npm install` 같은 명령도 실행하지 않는다.
3. 대상 폴더 밖을 가리키는 심볼릭 링크는 따라가지 않는다.
4. 웹은 GET 요청만 보낸다. 공격 문자열, 로그인 시도, 폼 전송은 하지 않는다.
5. 다른 사이트로 이동하면 멈춘다. 노출 파일 확인은 `--owned`를 붙일 때만 한다.
6. 패키지 목록과 소스를 외부로 보내지 않는다. DB를 받아 내 컴퓨터에서 대조한다.
7. 검사하지 못한 것은 반드시 결과에 적는다. "못 봤다"를 "안전하다"로 보이게 하지 않는다.

> 본인 소유이거나 허락받은 사이트만 점검하세요.

## 종료 코드 (CI 연동용)

| 코드 | 뜻 |
|---|---|
| 0 | `--fail-on` 기준(기본 high) 이상의 문제 없음 |
| 1 | 기준 이상의 문제 발견 |
| 2 | 검사 실패 또는 불완전 (DB 없음, 해석 못 한 파일 등) |

오탐인 줄에는 `seccheck: ignore` 주석을 달면 제외되고, 제외된 건수가 결과에 표시됩니다.

## 정기 자동 점검 (GitHub Actions)

매주 월요일 새벽(한국 시간)에 사이트를 자동으로 점검합니다. 켜려면 한 번만 설정하면 됩니다.

1. 저장소의 **Settings → Secrets and variables → Actions → New repository secret**
2. Name은 `SITES`, Secret에는 점검할 주소를 한 줄에 하나씩 입력.
   다른 화면도 보려면 `사이트1.example /admin.html /login`처럼 뒤에 경로를 적습니다.
3. **Actions → 정기 보안 점검 → Run workflow**로 바로 실행해 확인

- `높음` 이상이 나오거나 검사가 불완전하면 실행이 실패로 표시됩니다.
- 공개 저장소의 실행 기록은 누구나 볼 수 있어, 주소와 취약점 내용은 빼고 건수만 남깁니다.
  비공개 저장소에서는 전체 보고서(`seccheck-report`)도 첨부됩니다.
- 60일 동안 저장소에 활동이 없으면 GitHub가 공개 저장소의 정기 실행을 끕니다. Actions 탭에서 다시 켤 수 있습니다.

## 심각도를 정하는 기준

- **SQL**: 값을 문자열에 직접 넣으면 `높음`. 값은 `?` 같은 자리표시자로 넘기고 열·표 이름만 끼워 넣으면 `보통`입니다.
- **보안 헤더**: 있는지뿐 아니라 값도 봅니다. (`max-age=0`인 HSTS, `'unsafe-inline'`을 허용한 CSP 등)
- **내부망 주소**(192.168.x.x, localhost 등)는 HTTPS가 없어도 문제로 세지 않고 알리기만 합니다.
- **`.env`**: `.gitignore`에 적혀 있어도 이미 Git에 올라가 있으면 `높음`입니다.
- 연결 실패나 502·503·504는 한 번 더 시도하고, 그래도 안 되면 확인 실패로 적습니다.

## 한계

- "발견된 문제 없음"은 **검사한 범위**에서 없다는 뜻입니다. 로그인·권한 같은 업무 로직의 결함은 찾지 못합니다.
- 코드 규칙은 한 파일 안의 패턴만 봅니다. 여러 함수를 거치는 데이터 흐름은 추적하지 않습니다.
- 버전이 고정되지 않은 의존성(`^1.2.0`, `>=3`)은 대조할 수 없습니다. 잠금 파일이 필요합니다.
- `.env`는 지금 Git에 올라가 있는지만 봅니다. 예전에 커밋했다가 지운 기록은 찾지 못합니다.
- WordPress 본체와 플러그인의 취약점은 DB에 없어 대조하지 못합니다. (사용 여부만 표시)
- `pom.xml`과 `build.gradle`에는 직접 의존성만 있어 간접 의존성은 빠집니다. `gradle.lockfile`이 있으면 모두 봅니다.
- 버전 번호가 없는 `script`나 번들에 합쳐진 라이브러리는 웹 점검으로 알 수 없습니다.

---

## 이어서 작업하기 (다른 환경/세션용)

### 현재 상태 (2026-12-31)

v0.5.0 완성 (Windows exe 추가). 테스트 52개 모두 통과.

```bash
python -m unittest discover -s tests   # 인터넷과 실제 DB 없이 몇 초 안에 끝남
```

### 구조

| 파일 | 역할 |
|---|---|
| `seccheck/cli.py` | 명령줄, 종료 코드 |
| `seccheck/quick.py` | 간단 실행: 대상 종류 판별, DB 자동 준비, 보고서 저장 |
| `start.bat`, `start.command` | 더블클릭 실행 파일 |
| `packaging/exe_entry.py` | Windows exe의 시작점 |
| `seccheck/source.py` | 폴더 탐색, 파일별 점검 연결 |
| `seccheck/deps.py` | 의존성 파일 해석, DB 대조 |
| `seccheck/osvdb.py` | OSV DB 내려받기·저장·조회, 심각도, 안전한 버전 계산 |
| `seccheck/versions.py` | 취약 범위 판정, semver와 PEP 440 비교, 생태계 등록표(`VERSION_KEYS`) |
| `seccheck/version_order.py` | Maven, RubyGems, Composer, NuGet 버전 비교 |
| `seccheck/code_py.py`, `code_js.py`, `code_multi.py` | 언어별 코드 규칙 (`RULES`에 설명, 아래에 탐지 로직) |
| `seccheck/sqlparts.py` | 조립한 SQL에 값이 직접 들어갔는지 판정 |
| `seccheck/gitindex.py` | git을 실행하지 않고 `.git/index`에서 추적 파일 읽기 |
| `seccheck/secrets.py` | 비밀키 패턴 |
| `seccheck/web.py` | 웹사이트 수동 점검 |
| `seccheck/report.py` | 터미널·JSON·HTML 출력 |
| `.github/workflows/` | 테스트(`test.yml`), 정기 점검(`scan.yml`, 실행기는 `.github/scheduled_scan.py`), exe 배포(`release.yml`) |

### 정해 둔 것과 이유

- **OSV API 대신 전체 덤프**: 검사 대상의 패키지 목록이 외부로 나가지 않고, 오프라인에서도 동작한다.
- **PHP만 Packagist 권고 목록을 추가로 받음**: OSV에 없는 PHP 권고가 있었다. (예제 55건 중 22건)
- **외부 패키지 0개**: 보안 도구 자체의 공급망 위험을 없앤다.
- **추천 버전은 다시 대조**: 수정 버전에 다른 취약점이 있을 수 있어 깨끗해질 때까지 올린다.
- DB 위치는 `~/.cache/seccheck/osv.sqlite`. `--db`나 `SECCHECK_DB`로 바꾼다.

### 검증한 것

- 버전 비교: DB 속 실제 버전으로 `packaging`(40만 쌍), node `semver`(20만 쌍)와 비교해 불일치 0건
- npm: 패키지 7개짜리 예제에서 `npm audit`의 권고 102건을 모두 탐지 (1건은 별칭이라 합쳐서 표시)
- PyPI: 패키지 8개짜리 예제에서 `pip-audit`와 비교해 누락 0건, 과잉 0건
- PHP: 패키지 3개짜리 예제에서 `composer audit`의 권고 55건을 모두 탐지
- 버전 비교: Maven, RubyGems 공식 구현과 각 15만 쌍 비교해 불일치 0건. Composer는 15만 쌍 중 33건으로,
  `beta.5.1`과 `beta.5.4`처럼 시험판 번호가 두 단계인 드문 경우에만 다르다.
- NuGet, Go, Rust는 공식 도구와 비교하지 않고 단위 테스트와 예제로만 확인
- 인증서: 로컬 TLS 서버로 신뢰 불가·만료 임박 두 경우 모두 확인

### 새 exe 배포하기

1. `pyproject.toml`과 `seccheck/__init__.py`의 버전을 올려 `main`에 올립니다.
2. **Actions → Windows exe 배포 → Run workflow**를 누릅니다. 테스트와 exe 확인을 통과해야 Releases에 올라갑니다.

### 다음에 할 만한 일

- [ ] Rust 코드 규칙, Dart·Elixir·Swift 의존성
- [ ] 생태계 추가 방법: `versions.VERSION_KEYS`에 버전 비교 함수 등록 → `deps.py`의 `_LOCKS`나 `_MANIFESTS`에
      파일 해석기 등록 → `tests/`에 테스트 추가. DB 내려받기는 자동으로 따라온다.

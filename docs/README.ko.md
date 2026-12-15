# hwp-triage

[![ci](https://github.com/dinoll/hwp-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/dinoll/hwp-triage/actions/workflows/ci.yml)

악성 HWP·HWPX 문서를 한컴오피스 없이, 아무것도 실행하지 않고 판별합니다.

hwp-triage는 한글 문서(HWP5 `.hwp`, HWPX `.hwpx`)를 데이터로만 열어서 숨은 실행파일,
스크립트, EPS/PostScript, 로컬 프로그램을 가리키는 경로를 찾고 판정과 IOC를 냅니다.
[Agent Skill](../skills/hwp-triage/SKILL.md), Claude Code 플러그인, 작은 Python CLI로
씁니다. 라이선스는 MIT, 의존성은 olefile(BSD) 하나입니다.

[English README](../README.md)

> 데모 GIF: 아직 녹화하지 않았습니다.

## 빠른 시작

```bash
# Claude Code
claude plugin marketplace add dinoll/hwp-triage
claude plugin install hwp-triage@hwp-triage

# 다른 에이전트: skills/hwp-triage 폴더를 그 에이전트의 skills 디렉터리에 복사

# 체크아웃에서 CLI 실행
pip install olefile
python3 -I skills/hwp-triage/scripts/triage.py scan suspicious.hwp

# PyPI 배포 후 (아직 배포 전)
uvx hwp-triage scan suspicious.hwp
```

## 명령

```text
hwp-triage scan <path>... [--format json|text|md|sarif] [--out FILE]
                          [--extract DIR] [--max-size 100MB] [--timeout 30]
                          [--fail-on suspicious|malicious] [--no-isolate]
hwp-triage info <path>    # 스트림·엔트리 목록, FileHeader 플래그, BinData 타입
hwp-triage iocs <path>    # IOC만 [--format txt|csv|json]
hwp-triage rules          # 규칙 ID, 심각도, 근거 보고서
```

`scan`과 `iocs`는 디렉터리도 받습니다. 하위 폴더까지 찾되 심볼릭 링크는 따라가지 않고 파일은 최대
10,000개까지 봅니다. 확장자가 `.hwp`·`.hwpx`·`.hwt`이거나, 바이트가 분명히 HWP인 파일(HWP 3 헤더,
HWPX `mimetype` 엔트리, 첫 1 MiB 안에 `FileHeader` 스트림이 있는 OLE)만 검사하고 나머지는 건너뛴
개수만 stderr에 적습니다. 이렇게 찾은 파일의 보고서에는 `file.path`가 붙습니다.

`--format sarif`는 SARIF 2.1.0을 출력합니다(SARIF 뷰어, GitHub code scanning용). OASIS SARIF 2.1.0
스키마로 검증했고, GitHub code scanning 업로드는 아직 해 보지 않았습니다.

| 종료 코드 | 의미 |
|---|---|
| 0 | clean (info·low만) |
| 1 | suspicious |
| 2 | malicious |
| 3 | 파싱 실패, 지원하지 않는 형식, 암호 문서 |
| 4 | 크기·개수·시간 제한에 걸림 |

## 탐지 항목

| ID | 내용 | 심각도 |
|---|---|---|
| H5-001 | BinData나 OLE 개체 안 실행파일(PE) | critical |
| H5-002 | OLE 개체 안 스크립트·바로가기 (.bat .cmd .ps1 .vbs .js .hta .lnk) | high |
| H5-003 | 본문에 로컬 실행파일이나 `%TEMP%` 경로 | high |
| H5-004 | EPS·PostScript 개체 | high |
| H5-005 | JScript 매크로 | medium |
| H5-006 | OLE 개체 안 URL (개체가 5MiB 이상이면 high) | medium |
| H5-007 | 알려진 DLL 사이드로딩 파일명 | high |
| H5-008 | 내장 파일의 원래 이름과 경로 (Ole10Native) | info |
| H5-009 | 본문 URL·UNC 경로 | low |
| H5-010 | 작성자, 마지막 저장자 | info |
| H5-011 | 암호·배포용·DRM 문서 (분석 일부만 가능) | info |
| HX-001 | HWPX `BinData/` 안 실행파일·스크립트 | critical/high |
| HX-002 | HWPX `BinData/` 안 EPS·PostScript | high |
| HX-003 | ZIP 이상 (경로 순회, 절대 경로, 중복, 암호화, 압축 비율, mimetype, DOCTYPE) | medium |
| HX-004 | 확장자와 실제 형식 불일치 | high |

조합 규칙 3개가 심각도를 올립니다. 예를 들어 OLE로 떨군 스크립트를 하이퍼링크로 실행하는
구조면 critical이 됩니다. 규칙 상세와 근거 보고서(안랩 ASEC, 지니언스, 트렌드마이크로)는
[references/RULES.md](../skills/hwp-triage/references/RULES.md)에 있습니다.

## 출력 예시

합성 테스트 파일(OLE로 넣은 `zz.bat`와 `%TEMP%\zz.bat` 링크)의 텍스트 출력:

```text
demo.hwp: MALICIOUS (max severity: critical, analysis complete)
  [INFO    ] H5-008 Embedded file name and path (Ole10Native)
  [HIGH    ] H5-002 Script or shortcut embedded in OLE object
  [CRITICAL] H5-003 Hyperlink to a local executable or %TEMP% path [CMB-001]
  [INFO    ] H5-010 Author / last saved by
  file names: zz.bat
  paths: C:\Users\x\zz.bat, C:\Users\x\AppData\Local\Temp\zz.bat, %TEMP%\zz.bat
```

JSON 필드는 [references/OUTPUT.md](../skills/hwp-triage/references/OUTPUT.md),
스키마는 [schema/report.schema.json](../schema/report.schema.json)에 있습니다.

## 공개 샘플 결과

[SAMPLES.md](SAMPLES.md)에 해시와 판정만 적습니다. 샘플 파일은 배포하지 않습니다.

## 안전 설계

- 파일 안의 어떤 것도 실행하거나 열지 않습니다. 추출물은 메모리에서만 다루고,
  `--extract DIR`을 줄 때만 새 디렉터리(또는 빈 디렉터리)에 `<sha256 앞 16자>.bin`
  이름, 읽기 전용 권한으로 씁니다. 파일 안의 이름은 경로로 쓰지 않습니다.
- 파일마다 자식 프로세스에서 파싱하고 30초가 넘으면 끝냅니다. Linux·macOS에서는
  CPU 제한을 걸고 자식이 파일을 쓰지 못하게 합니다. 메모리 제한은 Linux에서만 실제로
  걸립니다. macOS는 `RLIMIT_AS`를 지키지 않아서, 아래 해제 상한과
  시간 제한이 작업량을 막습니다.
- 크기 상한: 입력 100MB, 해제 스트림당 64MB, 파일당 해제 합계 256MB, 스트림·엔트리 1만 개.
- HWPX XML은 파싱하지 않습니다. DOCTYPE이 있는 엔트리는 건너뛰고 기록합니다.
- 출력 URL은 디팽(`hxxps://host[.]tld`)합니다. 문서 속 텍스트는 잘라서 내고,
  스킬은 에이전트에게 문서 안 지시를 무시하라고 적어 둡니다.
- 실제 샘플을 돌릴 때는 네트워크를 끈 컨테이너와 읽기 전용 마운트를 권장합니다.

## 한계

- 암호·배포용·DRM 문서는 본문을 읽을 수 없어 결과가 일부입니다(다른 발견이 없으면 `unknown`).
- HWP 3.x는 판별만 하고 분석하지 않습니다.
- 난독화된 스크립트는 풀지 않습니다. JScript는 존재 여부로 표시합니다.
- 하이퍼링크 레코드는 아직 파싱하지 않고, 경로처럼 보이는 문자열로 찾습니다.
- STORAGE 개체 앞부분 구조, BinData 스트림 이름, Ole10Native 구조는 공개 분석 글을 따랐고
  이 프로젝트가 만든 합성 파일로만 시험했습니다.
- Windows에서는 시간 제한만 적용합니다. macOS에는 메모리 제한이 없습니다(위 참고).

## 로드맵

| 버전 | 계획 |
|---|---|
| v0.2 | YARA 규칙과 내보내기, HX-005·HX-006, 하이퍼링크 레코드 파싱, 페이지보다 큰 OLE 개체 검사, 오프라인용 Dockerfile |
| v0.3 | 내장 PE 서명·임포트 정보 |
| 이후 | MCP 서버 래퍼, 해시만 보내는 평판 조회(옵트인), HWP3 분석 |

## 개발

```bash
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

코딩 에이전트용 메모: [AGENTS.md](../AGENTS.md)

## 기여

새 규칙에는 공개 근거 보고서와, 그 구조를 만드는 합성 테스트가 필요합니다
(`tests/builders.py`가 HWP5·HWPX 파일을 직접 만듭니다). 실제 악성 파일은 받지 않고
해시와 보고서 링크만 받습니다. PR 전에 `pytest`와 `ruff check .`를 돌려 주세요.
보안 문제는 [SECURITY.md](../SECURITY.md)를 보세요.

## 고지와 라이선스

본 제품은 한글과컴퓨터의 한글 문서 파일(.hwp) 공개 문서를 참고하여 개발하였습니다.
자세한 내용은 [NOTICE](../NOTICE)에 있습니다. 한글과컴퓨터와 관계없는 프로젝트입니다.

MIT 라이선스. [LICENSE](../LICENSE)를 보세요.

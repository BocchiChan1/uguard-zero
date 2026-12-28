### uGuard Zero — Zero-Telemetry Local MV3 Ad & Tracker Blocker

**외부 서버 전송 0% (`connect-src 'self'`)**로 동작하는 독립 오픈소스 Manifest V3 로컬 광고·추적·피싱 차단기입니다. 공개 오픈소스 필터 목록(EasyList, EasyPrivacy, List-KR, uAssets, AdGuard Filters, URLhaus 등)을 오프라인 도메인 압축(Domain-Folding) 엔진으로 컴파일해 Chrome MV3 정적 규칙 보장 한도(`30,000`) 안에 100% 수용합니다.

A 100% local, zero-telemetry Manifest V3 ad, tracker, and phishing blocker compiled offline from public open-source filter lists, enforcing `connect-src 'self'` with zero external network requests.

#### v1.1.0 주요 업그레이드

- **웜부트 DNR 0-쓰기 최적화**: 브라우저 재기동 시 활성 규칙셋 및 동적 규칙 Diff 비교로 불필요한 DNR 재기록 **0건** 달성
- **예외 사이트 / 전체 OFF 실시간 `MAIN` 쉴드 연동**: 사이트별 보호 OFF 또는 전체 일시중지 시 네트워크 DNR·코스메틱뿐 아니라 `MAIN` 월드 쉴드(`sendBeacon`, `window.open`, YouTube JSON 프루닝, 안티 애드블록 상수)까지 즉시 일시 중지 및 복원
- **권한 최소화 & 안티 지문 격리**: 미사용 `scripting` 권한 제거, `web_accessible_resources`에 `use_dynamic_url: true` 적용
- **오픈소스 필터 최신화 및 시크릿 스캐너 위생 강화**: 빌드 단계에서 피싱 차단 URL 내 제3자 봇/토큰 패턴을 자동 정제해 포크·CI 환경의 시크릿 스캐너 오탐 0건 보장
- **라이선스·출처·비공식 고지 명확화**: `NOTICE.md`에 모든 상류 오픈소스 필터 출처·라이선스·상표 비공식 면책 조항 완비

#### 핵심 스펙 (Verified v1.1.0 Build Metrics)

- **원본 오픈소스 통합 규칙**: **321,708개** (글로벌 광고 · 한국어 광고 · 추적 방지 · 방해 요소 · 로컬 악성/피싱)
- **압축 MV3 DNR 규칙**: **28,242개** (RE2 정규식 79개 포함 · Chrome 보장 최소 한도 `30,000` 이내 100% 수용)
- **로컬 차단 도메인 수**: **241,074개** (중복 제거 및 도메인 폴딩 완료)
- **규칙셋 디스크 용량**: 약 **10.7 MB**
- **외부 서버 통신**: **0건** (원격 필터 다운로드, 클라우드 조회, 통계 전송, 삭제 추적 URL, 영구 클라이언트 ID 없음 · CSP `connect-src 'self'` 물리 차단)

#### 크롬 / 브레이브 / 엣지 / Chromium 설치 방법 (1분)

1. [GitHub Releases](https://github.com/BocchiChan1/uguard-zero/releases/latest)에서 `uGuard-Zero-v1.1.0.zip`을 내려받아 압축을 풀거나 저장소를 클론합니다:
   ```bash
   git clone https://github.com/BocchiChan1/uguard-zero.git
   ```
2. 브라우저 주소창에 `chrome://extensions` (`brave://extensions`, `edge://extensions`) 입력
3. 우측 상단 **개발자 모드 (Developer mode)** 활성화
4. 좌측 상단 **압축해제된 확장 프로그램을 로드합니다 (Load unpacked)** 클릭
5. 압축을 푼 폴더(`uguard-zero`) 선택 → 즉시 활성화

#### 주요 기능

- **5대 모듈형 MV3 DNR 규칙셋**: `core-ads` · `korean-ads` · `privacy-stealth` · `annoyances` · `security-local` 개별 온/오프
- **사이트별 동적 제어 (파워 매트릭스)**: 서드파티 스크립트·서드파티 iframe·코스메틱 필터를 사이트별로 즉시 제어
- **요소 재퍼 & 영구 피커**: 클릭 한 번으로 방해 요소를 즉시 제거(재퍼)하거나 사이트별 CSS 규칙으로 영구 저장(피커)
- **로컬 스텔스 & ExtendedCSS**: 트래커 `sendBeacon`/`<a ping>`·팝언더 차단, YouTube 광고 JSON 프루닝, 한국어 포털 정밀 숨김 (예외 사이트·전체 OFF 시 즉시 해제)

#### 오프라인 필터 재빌드 및 자체 검증

```bash
# 1. 로컬에 준비된 오픈소스 MV3 필터 규칙셋을 읽어 오프라인 재병합·압축
#    (경로 직접 지정 시 --ubo-dir / --adg-dir 또는 UGUARD_UBO_DIR / UGUARD_ADG_DIR 사용)
python tools/build_merged_rulesets.py

# 2. 보안(외부 통신 0%) · MV3 스키마 · 웜부트 0-쓰기 · MAIN 쉴드 일시중지 · ExtendedCSS · 공개 위생 전수 검증
node tests/verify_extension.mjs
```

#### 라이선스 및 비공식 고지 (GPL-3.0 · Non-Affiliation)

- 본 프로젝트는 **[GNU General Public License v3.0 (GPL-3.0)](LICENSE)** 하에 배포되는 독립 오픈소스 소프트웨어입니다.
- `uGuard Zero`는 uBlock Origin(Raymond Hill), Adguard Software Ltd., EasyList, List-KR 등 상류 오픈소스 프로젝트와 **제휴·후원·공식 연관이 없는 독립 프로젝트**입니다.
- 통합에 사용된 공개 오픈소스 필터 목록의 상세 저작권·라이선스·공식 저장소 출처는 [NOTICE.md](NOTICE.md)를 참고하세요.

# uGuard Zero — Zero-Telemetry MV3 Merged AdBlocker (uBO × AdGuard)

**외부 서버 전송 0% (`connect-src 'self'`)**로 동작하면서 **uBlock Origin의 초고밀도 MV3 도메인 압축(Domain-Folding) 엔진**과 **AdGuard의 광범위 필터·ExtendedCSS·스텔스 프라이버시 기능**을 로컬에서 하나로 병합한 Manifest V3 브라우저 확장 프로그램입니다.

A 100% local, zero-telemetry Manifest V3 ad & tracker blocker that combines uBlock Origin's domain-folded DNR compression with AdGuard's broad filter coverage, ExtendedCSS (`:has-text`, `:upward`, `:matches-css`, `:remove`), and local Stealth guards.

## 핵심 스펙 (Verified Build Metrics)

- **원본 통합 규칙**: **321,708개** (uBlock Origin Lite + AdGuard 핵심·한국어·프라이버시·방해요소·악성/피싱 목록 병합)
- **압축 MV3 DNR 규칙**: **28,236개** (RE2 정규식 79개 포함 · Chrome 보장 최소 한도 `30,000` 이내 100% 수용)
- **로컬 차단 도메인 수**: **241,079개** (중복 제거 및 도메인 폴딩 완료)
- **규칙셋 디스크 용량**: 약 **10.9 MB** (원본 uBO 29.3 MB + AdGuard 121 MB 대비 약 **14배 경량화**)
- **외부 서버 통신**: **0건** (텔레메트리, SafeBrowsing 클라우드 조회, 백엔드 업데이트 체크, 적중 통계 POST, 삭제 추적 URL, 영구 클라이언트 ID 전부 제거 · CSP `connect-src 'self'` 물리 차단)

## 크롬 / 브레이브 / 엣지 / Chromium 설치 방법 (1분)

1. 이 저장소를 클론하거나 ZIP으로 내려받아 압축을 풉니다:
   ```bash
   git clone https://github.com/BocchiChan1/uguard-zero.git
   ```
2. 브라우저 주소창에 `chrome://extensions` (Brave는 `brave://extensions`, Edge는 `edge://extensions`) 입력
3. 우측 상단 **개발자 모드 (Developer mode)** 활성화
4. 좌측 상단 **압축해제된 확장 프로그램을 로드합니다 (Load unpacked)** 클릭
5. 클론한 저장소 루트 폴더(`uguard-zero`) 선택 → 즉시 활성화

## 주요 기능

- **5대 모듈형 MV3 DNR 규칙셋**: `core-ads` · `korean-ads` · `privacy-stealth` · `annoyances` · `security-local` 개별 온/오프
- **사이트별 동적 제어 (uBO 매트릭스)**: 서드파티 스크립트·서드파티 iframe·코스메틱 필터를 사이트별로 즉시 제어
- **요소 재퍼 & 영구 피커**: 클릭 한 번으로 방해 요소를 즉시 제거(재퍼)하거나 사이트별 CSS 규칙으로 영구 저장(피커)
- **로컬 스텔스 & ExtendedCSS**: 트래커 `sendBeacon`/`<a ping>`·팝언더 차단, YouTube 광고 JSON 프루닝, 네이버 파워링크 등 한국어 포털 정밀 숨김

## 오프라인 필터 재빌드 및 자체 검증

```bash
# 1. 로컬 설치된 uBO Lite + AdGuard MV3 규칙셋을 읽어 오프라인 재병합·압축
#    (자동 탐지 실패 시 --ubo-dir / --adg-dir 또는 UGUARD_UBO_DIR / UGUARD_ADG_DIR 지정)
python tools/build_merged_rulesets.py

# 2. 보안(외부 통신 0%) · MV3 스키마 · 광고/정상 URL · ExtendedCSS · Scriptlet · 공개 위생 전수 검증
node tests/verify_extension.mjs
```

## 라이선스

[GNU General Public License v3.0 (GPL-3.0)](LICENSE) · 상세 오픈소스 출처 및 제거된 외부 통신 채널 감사 내역은 [NOTICE.md](NOTICE.md)를 참고하세요.

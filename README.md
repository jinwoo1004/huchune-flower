# 🌷 후추네 계절 생화 꽃다발 — 주문 페이지 · 관리자 대시보드

매주 계절에 어울리는 생화로 구성한 꽃다발을 사이즈별로 고르고, 꽃가방 추가·픽업 시간·주문자 정보를 단계별로 입력해 주문서 문구를 만들어 주는 주문 페이지입니다.

- 주문 페이지: https://huchune-flower.surge.sh/ (`index.html`, 라이브) · 백업 https://jinwoo1004.github.io/huchune-flower/
- 관리자 페이지: https://huchune-flower.surge.sh/admin.html (`admin.html` + `admin.js`)
  - 사장이 승인한 **관리자 코드**를 가진 사람만 열립니다. 코드는 피클이 `tools/approve-admin.sh <이름>`으로 발급합니다.
  - 주문 데이터는 `data/<sha256(코드) 앞 16자>.json` 으로 암호화해 올려 둔 스냅샷을 브라우저에서 복호화해 보여 줍니다(읽기 전용).
  - `data/` 안의 파일은 코드별 키(PBKDF2-SHA256 10만 회 + AES-GCM)로 암호화되어 있어 코드 없이는 읽을 수 없습니다.
- 꽃 사진: `photos.json` (사이즈별 사진 URL 목록) + `photos/<size>/` 폴더. 규격은 `tools/photos-schema.md` 참고.

> 사이즈별 수량을 여러 개 담고 꽃가방(3,000원)을 함께 주문할 수 있습니다. 주문서 화면에서 **주문 보내기**를 누르면 Google Forms로 주문이 자동 접수되고, 5분마다 운영관리 시트(`주문내역`)에 저장됩니다.

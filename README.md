# URL-checker

받은 링크가 안전한지 분석해 주는 웹 서비스. URL 구조, DNS, HTTPS·TLS 인증서, 리다이렉트를 검사하고, AI 모델(로지스틱 회귀)이 계산한 위험 점수로 안전·주의·위험을 판정한다.

## 폴더 구성

| 파일 | 역할 |
| --- | --- |
| `index.html` | 화면 전체 (시작·분석중·결과 요약·상세 분석), URL 구조 분석, AI 점수 계산, 검사 기록 저장 |
| `api/check.py` | 서버 검사 `POST /api/check` (DNS, TLS 인증서, 리다이렉트, 내부 주소 접속 차단) |
| `requirements.txt` | 서버에 필요한 패키지 (certifi: 인증서 검증용 목록) |
| `ai/URL-checker_모델학습.ipynb` | Colab에서 AI 모델을 학습하는 노트북 |

## 1. 배포하기 (GitHub → Vercel)

1. GitHub에서 새 저장소(`url-checker`)를 만든다.
2. 이 폴더의 파일을 전부 올린다. 웹에서 **Add file → Upload files**로 폴더째 끌어다 놓아도 된다(`api`, `ai` 폴더 구조 유지).
3. Vercel에서 연결한다.
   - 기존 주소(url-checker-gray.vercel.app)를 그대로 쓰려면: 기존 프로젝트 → **Settings → Git → Connect Git Repository**에서 이 저장소를 연결한다.
   - 새로 만들려면: **Add New → Project**에서 저장소를 고르고, 설정은 건드리지 않고 **Deploy**를 누른다.
4. 이후에는 GitHub에 파일을 올릴 때마다 자동으로 다시 배포된다.

`api/check.py`는 Vercel이 자동으로 서버 함수로 인식한다. 따로 설정할 것은 없다.

> `index.html`을 그냥 더블클릭해서 열면 서버 검사(DNS·TLS·리다이렉트)는 '확인 불가'로 나온다. 정상이다. 배포된 주소에서는 제대로 동작한다.

## 2. AI 모델 연결하기

1. 공공데이터포털(data.go.kr)에서 **한국인터넷진흥원 피싱사이트 URL** CSV를 받는다.
2. 정상 주소가 들어 있는 CSV를 준비한다. 예를 들어 Kaggle의 피싱 URL 데이터셋에서 정상 주소만 골라 쓴다.
3. Colab에서 `ai/URL-checker_모델학습.ipynb`를 연다(파일 → 노트북 업로드).
4. 위에서부터 실행한다. 고칠 곳은 2번 칸(파일 이름, 열 이름)뿐이다.
5. 마지막 칸에 나온 `const MODEL = {...};` 한 줄을 복사해서, `index.html`의 `const MODEL = null;` 자리에 붙여넣고 다시 올린다.

- 모델을 넣기 전에는 기본 점수(+10, +20)로 계산된다.
- 넣은 뒤에는 결과 화면에 'AI 모델 계산'이 표시되고, 상세 분석의 설명 카드에 'AI 점수 +N점'이 나온다.

## 3. 검사 기록 저장하기 (Firebase, 선택)

1. Firebase 콘솔에서 프로젝트를 만들고 **Firestore Database**를 만든다(위치: asia-northeast3 서울).
2. 프로젝트 설정 → 내 앱 → 웹 앱 추가 후, 나오는 `firebaseConfig` 값을 `index.html`의 `const FIREBASE_CONFIG = null;` 자리에 넣는다. 이 값은 공개되어도 되는 값이다.
   ```
   const FIREBASE_CONFIG = {apiKey:"...", authDomain:"...", projectId:"...", storageBucket:"...", messagingSenderId:"...", appId:"..."};
   ```
3. Firestore → 규칙에 아래를 붙여넣고 게시한다. 이 규칙은 기록 추가만 허용하고, 남이 읽거나 지우는 것은 막는다.
   ```
   rules_version = '2';
   service cloud.firestore {
     match /databases/{database}/documents {
       match /{col}/{doc} {
         allow create: if col in ['검사기록', '항목결과', '위험신호'];
         allow read, update, delete: if false;
       }
     }
   }
   ```
4. 검사할 때마다 `검사기록` 1개, `항목결과` 4개, `위험신호`(걸린 개수만큼)가 쌓인다. 주소의 `?` 뒷부분은 개인 정보가 있을 수 있어 저장하지 않는다.

## 판정 규칙 요약

- **URL 신호 8개 (AI 모델 입력):** HTTPS 미사용, IP 직접 사용, 75자 초과, 특수문자(@ % $ ! *), 서브도메인 3개 이상, 의심 끝부분, 유명 사이트 흉내, 단축 URL 사용
  - 의심 끝부분 목록은 KISA 피싱 데이터에 자주 나오는 끝부분으로 노트북이 자동으로 고른다. 기본값은 .xyz .top .click .icu .shop .site .live .vip .beauty .black .miami .wtf .show .uno이다.
  - 단축 URL 목록은 bit.ly, han.gl, c11.kr, me2.do 등이다.
  - 데이터에 20번 미만으로 나온 특징은 학습에서 빼고 기본 점수로 계산한다.
  - 신호별 AI 점수는 '그 신호 하나만 있을 때 점수 − 신호가 없을 때 점수'로 표시한다.
- **서버 신호 6개 (고정 점수):**
  - +20점: DNS 응답 없음, 인증서 없음, 인증서 만료, 인증서 도메인 불일치
  - +10점: 리다이렉트 3회 이상, 다른 사이트로 이동
- **등급:** 합계 0~9점 안전 / 10~29점 주의 / 30점 이상 위험
- **확인 불가:** 서버 검사에 실패한 항목은 '확인 불가'로 표시하고 점수에서 뺀다.

## 서버 보안 (SSRF 방어)

- 접속 전에 도메인을 IP로 바꾸고, 하나라도 공인 IP가 아니면 접속하지 않는다. localhost, 사설 IP, 169.254.x 등이 해당된다.
- 검사를 통과한 IP로만 접속한다. DNS를 다시 묻지 않으므로 DNS 리바인딩 공격을 막는다.
- 80, 443 포트만 허용한다. 리다이렉트는 최대 5번까지 따라가고, 단계마다 같은 검사를 다시 한다.
- 연결마다 3초, 전체 8초 시간 제한을 둔다. 페이지 본문은 내려받지 않는다.

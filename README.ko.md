# Webker

[English](README.md)

Webker는 IIS 웹 서버 업그레이드 후 보안 상태를 확인하는 블랙박스 점검 도구입니다. `curl`로 점검 대상에 실제 요청을 보내고, 받은 응답을 33개 항목의 체크리스트로 판정합니다. 결과는 CSV 표로 나오며, 사람이 판정을 하나하나 다시 확인할 수 있도록 검토 문서와 원본 패킷 기록도 함께 남깁니다.

Python 표준 라이브러리만 사용합니다.

## 요구 사항

- Python 3.7 이상
- `PATH`에 있는 `curl`. `--compressed` 옵션을 쓰므로 압축 지원(libz, brotli, zstd 중 하나)이 포함된 빌드여야 합니다.

## 사용법

```bash
python3 webker_kr.py https://www.example.com/
```

`webker_kr.py`는 출력만 한국어로 바꾸는 파일이고, 점검 기능은 `webker.py`에서 가져와 실행합니다. 두 파일을 같은 폴더에 두세요. 영어 출력이 필요하면 `webker.py`를 실행합니다.

```bash
python3 webker.py https://www.example.com/
```

| 옵션 | 설명 |
| --- | --- |
| `URL ...` | 점검 대상 URL |
| `-f`, `--file FILE` | 한 줄에 대상 URL 하나씩 적은 파일 (`#`으로 시작하는 줄은 주석) |
| `-o`, `--output PREFIX` | 출력 경로 접두사 (기본값: `webker-<시각>`) |
| `-k`, `--insecure` | TLS 인증서 검증 생략 |
| `-t`, `--timeout SECONDS` | 요청당 제한 시간 (기본값: 10) |
| `-d`, `--delay SECONDS` | 요청 간 최소 간격 (기본값: 0) |

종료 코드: 취약 항목이 없으면 `0`, 하나라도 있으면 `1`, 사용법·환경 오류면 `2`, 중단하면 `130`입니다.

## 결과 파일

한 번 실행하면 출력 접두사 이름으로 다음 파일이 생깁니다.

| 파일 | 내용 |
| --- | --- |
| `.csv` | 체크리스트 표입니다. 열은 `No`, `점검 항목`, `결과`, `비고 / 증적`(`#1~#89` 같은 응답 번호 포함), `PoC`(재현용 curl 명령)입니다. 대상이 여러 개면 대상마다 따로 나옵니다. |
| `.review.md` | 검토 문서입니다. 검토 방법, 응답 체인, 추가 요청, 항목별 판정 기준과 근거가 나오고, 맨 아래에 응답 헤더 원문이 붙습니다. |
| `.http` | 모든 요청과 응답의 원본 기록입니다. 보낸 헤더, 응답 헤더 원문, 응답 본문이 들어 있습니다. 표에 나온 응답은 `\| #번호 `로 검색하면 찾을 수 있습니다. |
| `.json` | 판정 결과, 근거, 응답 기록 전체를 담은 구조화 데이터입니다. |

`.review.md`와 `.json`에서는 Set-Cookie 값을 가리지만, `.http`에는 원본 값이 그대로 남습니다. `.http`는 민감 자료로 다루고, 보고서를 공유할 때는 빼세요.

## 판정

| 코드 | 의미 |
| --- | --- |
| `PASS` | 양호 |
| `FAIL` | 취약 |
| `REVIEW` | 수동 확인 필요 (자동으로 결론을 낼 수 없음) |
| `N/A` | 해당 없음 |
| `ERROR` | 점검 실패 |

자동 판정은 1차 결과입니다. `.review.md`의 근거와 응답 헤더 원문으로 항목마다 판정이 맞는지 다시 확인하세요.

## 체크리스트

### 1. HTTP 응답 헤더

| No | 점검 항목 |
| --- | --- |
| 1-1 | Server 헤더 버전 정보 노출 (예: Microsoft-IIS/0.0) |
| 1-2 | X-Powered-By 헤더 노출 |
| 1-3 | X-AspNet-Version / X-AspNetMvc-Version 헤더 노출 |
| 1-4 | 클릭재킹 방어 미흡 (X-Frame-Options / CSP frame-ancestors 없음) |
| 1-5 | Content-Security-Policy 미설정 |
| 1-6 | X-Content-Type-Options: nosniff 미설정 |
| 1-7 | Strict-Transport-Security (HSTS) 미설정 |
| 1-8 | 민감 페이지 캐시 허용 (Cache-Control / Pragma 미설정) |
| 1-9 | Referrer-Policy / Permissions-Policy 미설정 |

### 2. 쿠키 설정

| No | 점검 항목 |
| --- | --- |
| 2-1 | 쿠키 Secure 속성 미설정 |
| 2-2 | 쿠키 HttpOnly 속성 미설정 (ASP.NET_SessionId 등) |
| 2-3 | 쿠키 SameSite 속성 미설정 |
| 2-4 | 세션 쿠키 Path / Domain 범위 과다 |

### 3. 에러/정보 노출

| No | 점검 항목 |
| --- | --- |
| 3-1 | 사용자 정의 오류 페이지 미적용 (YSOD, 스택 트레이스, 소스 경로, 쿼리 노출) |
| 3-2 | customErrors mode="Off" (원격에 상세 오류 노출) |
| 3-3 | 존재하지 않는 페이지에 IIS 기본 404 페이지 노출 |
| 3-4 | 디버그 메시지 / 서버 내부 경로 (C:\inetpub 등) 노출 |
| 3-5 | 405 / 500 오류 본문에 버전 / 모듈 정보 노출 |

### 4. 파일/디렉터리 노출

| No | 점검 항목 |
| --- | --- |
| 4-1 | 디렉터리 리스팅 활성화 |
| 4-2 | 백업/임시 파일 존재 (.bak, .back, .bck, .old, web.config.bak, ~ 등) |
| 4-3 | web.config 직접 접근 가능 |
| 4-4 | /.git, /.svn, /App_Data, /bin 노출 |
| 4-5 | 소스 파일 다운로드 가능 (.cs / .config / .sql 확장자 매핑) |
| 4-6 | 샘플/기본 페이지 잔존 (iisstart.htm 등) |

### 5. HTTP 메서드/프로토콜

| No | 점검 항목 |
| --- | --- |
| 5-1 | OPTIONS 응답에 위험 메서드 표시 |
| 5-2 | PUT / DELETE / TRACE / WebDAV 활성화 |
| 5-3 | TRACE를 통한 XST (Cross-Site Tracing) |
| 5-4 | Host 헤더 인젝션 / 캐시 포이즈닝 |
| 5-5 | 미사용 가상 디렉터리 존재 |

### 6. 인증/세션/접근제어

| No | 점검 항목 |
| --- | --- |
| 6-1 | Windows / 익명 인증 설정 부적절 |
| 6-2 | 관리/배포 경로 노출 및 접근 제어 미흡 (/admin, /manager, /elmah.axd, /trace.axd) |
| 6-3 | ELMAH / trace.axd 정보 노출 |
| 6-4 | 세션 고정 (로그인 시 세션 ID 미재발급) |

항목별 자세한 판정 기준은 `webker_kr.py`의 `CHECKS`에 있고, `.review.md`와 `.json`에도 그대로 실립니다.

## 보내는 요청

점검 권한이 있는 시스템에만 사용하세요.

- 메인 페이지의 리다이렉트 체인을 따라간 뒤, 추가 요청은 메인 페이지와 같은 호스트(`www` 유무 차이 허용)에만 보냅니다.
- 존재하지 않는 경로, 요청 검증 오류(`?webker=<webker>`), 임의 메서드(`WEBKER`)로 오류 응답을 유도합니다.
- `PUT`에는 `If-Match: *`를 붙여 정상 서버라면 파일이 만들어지지 않게 합니다. 그래도 파일이 생기면 바로 지웁니다. `DELETE`는 존재하지 않는 파일에만 보냅니다.
- `TRACE`, `PROPFIND`, `OPTIONS`, 임의 `Host`·`X-Forwarded-*` 헤더, 자격 증명 없는 NTLM 협상 메시지도 보냅니다. Host 헤더 요청에는 캐시를 오염시키지 않도록 요청마다 고유 쿼리를 붙입니다.
- 로그인은 하지 않습니다. 세션 고정(6-4)은 로그인 전후를 직접 확인해야 합니다.
- 요청이 연속 3회 실패하거나 요청 제한(429)에 걸리면 남은 추가 요청을 보내지 않고 `ERROR`로 남깁니다.

## 라이선스

Webker는 [MIT 라이선스](LICENSE)를 따릅니다.

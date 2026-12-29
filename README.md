<div align="center">

<img src="docs/images/logo.png" alt="wireshrimp 로고" width="160">

# wireshrimp

**외부 라이브러리 없이 raw socket으로 직접 만든 패킷 캡처·분석기**

[![tests](https://github.com/Wireshrimp-2026/wireshrimp/actions/workflows/tests.yml/badge.svg)](https://github.com/Wireshrimp-2026/wireshrimp/actions/workflows/tests.yml)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Linux AF_PACKET](https://img.shields.io/badge/Linux-AF__PACKET-FCC624?logo=linux&logoColor=black)
![외부 라이브러리 0개](https://img.shields.io/badge/dependencies-0-0047FF)

[팀과 역할](#팀과-역할) · [실행 결과](#실행-결과) · [구조](#구조) · [문제 해결](#문제-해결) · [검증](#검증) · [실행 방법](#실행-방법)

</div>

---

## 소개

내 PC가 보내고 받는 패킷을 리눅스 raw socket으로 잡아 **Ethernet부터 응용 계층까지** 헤더를 바이트 위치대로 직접 해석합니다. TCP는 연결설정 → 데이터 전송 → 연결해제 과정을 연결마다 요약하고, traceroute는 홉 표로 정리합니다.

scapy나 libpcap 같은 캡처 라이브러리는 쓰지 않았습니다. 프레임 수신, 헤더 해석, 체크섬 계산, pcap 저장까지 Python 표준 라이브러리만으로 구현했고, 결과는 Wireshark와 필드 단위로 대조했습니다.

| 과목 | 기간 | 인원 | 기술 |
|---|---|---|---|
| 컴퓨터네트워크 설계<br>(2026학년도 2학기 팀 프로젝트) | 2026년 11월 | 2명 | Python 3 표준 라이브러리, Linux `AF_PACKET`,<br>Wireshark·tshark, GitHub Actions |

### 해석하는 프로토콜

| 계층 | 프로토콜 | 주요 내용 |
|---|---|---|
| 링크·네트워크 | Ethernet, IPv4, ICMP | 전체 필드, IP 체크섬 검증, ICMP 오류 안에 담긴 원본 헤더 |
| 전송 | TCP, UDP | TCP 옵션, 상대 Seq/Ack, 재전송 구분, UDP 체크섬 검증 |
| 응용 | HTTP, DNS | 요청·상태줄과 헤더, DNS 레코드와 이름 압축, DNS over TCP |
| 응용 | SMTP, POP3, IMAP | 명령·응답·메일 헤더, 비밀번호는 `****`로 가림 |
| 응용 | BitTorrent | 트래커, 피어 handshake·메시지, DHT, bencode 해석기 |
| 경로 | traceroute | UDP 방식과 ICMP 방식(`-I`) 홉 표, 홉별 RTT |

TLS는 암호화되어 있어 레코드 헤더(종류, 버전, 길이)만 표시합니다.

## 팀과 역할

<table>
  <tr>
    <td align="center" width="50%">
      <a href="https://github.com/eyes25"><img src="https://github.com/eyes25.png?size=240" width="120" alt="김준서"></a><br>
      <b>김준서</b><br>
      <a href="https://github.com/eyes25">@eyes25</a><br>
      패킷 · 연결 · 출력
    </td>
    <td align="center" width="50%">
      <a href="https://github.com/hyungunoh321"><img src="https://github.com/hyungunoh321.png?size=240" width="120" alt="오현근"></a><br>
      <b>오현근</b><br>
      <a href="https://github.com/hyungunoh321">@hyungunoh321</a><br>
      응용 프로토콜 · traceroute
    </td>
  </tr>
  <tr>
    <td valign="top">
      <ul>
        <li><code>AF_PACKET</code> 캡처, 송신·수신 구분, 커널 수신 시각</li>
        <li>Ethernet·IPv4·TCP·UDP 헤더 해석, IP·UDP 체크섬 검증</li>
        <li>TCP 연결 추적: 연결설정, 데이터, 연결해제, 재전송</li>
        <li>계층 파서를 합치는 <code>decode()</code>와 전체 실행 흐름</li>
        <li>화면·로그 출력, pcap 저장</li>
        <li>데이터 형식(<code>models.py</code>)과 설계 문서</li>
      </ul>
    </td>
    <td valign="top">
      <ul>
        <li>포트와 내용으로 응용 프로토콜 판별</li>
        <li>HTTP, DNS, SMTP·POP3·IMAP, TLS 레코드 해석</li>
        <li>BitTorrent 트래커·피어·DHT, bencode 해석기</li>
        <li>ICMP 해석, traceroute 홉 표</li>
        <li>평문 메일 테스트 서버</li>
        <li>GitHub Actions CI, HTTP·DNS 캡처의 tshark 대조</li>
      </ul>
    </td>
  </tr>
</table>

작업은 역할별 [issue](https://github.com/Wireshrimp-2026/wireshrimp/issues?q=is%3Aissue)로 나누고 [PR](https://github.com/Wireshrimp-2026/wireshrimp/pulls?q=is%3Apr)로 합쳤습니다.

## 실행 결과

### HTTP

`curl -4 http://neverssl.com`을 실행하고 캡처한 실제 출력입니다. 전체 로그는 [results/http.txt](results/http.txt)에 있습니다.

**패킷 한 개를 계층별로 해석**

```text
#12   22:35:44.416746  IN   TCP  34.223.124.45:80 -> 172.20.10.178:50630  len=4327
  [ETH ] dst=00:15:5d:bb:93:90 src=00:15:5d:68:46:ed type=0x0800(IPv4)
  [IP  ] ver=4 hlen=20 tos=0x00 total=4313 id=0x5efa flags=DF frag=0 ttl=241 proto=6(TCP) cksum=0xc451(ok)
         src=34.223.124.45 dst=172.20.10.178
  [TCP ] sport=80 dport=50630 seq=1 ack=77 (raw seq=677619700 ack=650825558)
         hlen=32 flags=ACK,PSH win=229 cksum=0x669e urg=0 opts=[NOP, NOP, TS val=495162083 ecr=1956638898]
  [HTTP] HTTP/1.1 200 OK
         Date: Mon, 23 Nov 2026 13:35:41 GMT
         Server: Apache/2.4.68 ()
         ...
         Content-Length: 3961
         Vary: Accept-Encoding
         Content-Type: text/html; charset=UTF-8
         body: 3961 bytes
```

**TCP 연결 하나를 처음부터 끝까지 요약**

```text
[CONN] 172.20.10.178:50630 <-> 34.223.124.45:80  (HTTP)
  연결설정  #1    OUT SYN      seq=0
            #8    IN  ACK,SYN  seq=0 ack=1
            #9    OUT ACK      seq=1 ack=1      (3-way handshake 완료)
  데이터    OUT 1개 세그먼트 76 bytes / IN 1개 세그먼트 4,261 bytes
  연결해제  #14   OUT ACK,FIN  seq=77 ack=4262
            #15   IN  ACK,FIN  seq=4262 ack=78
            #16   OUT ACK      seq=78 ack=4263      (정상 종료)
```

<details>
<summary><b>Wireshark로 연 화면: 같은 HTTP 응답과 DNS 응답</b></summary>
<br>

위 출력의 12번 패킷입니다. IP 체크섬 `0xc451`, 상대 Seq 1 / Ack 77, 본문 3961바이트가 같습니다.

<img src="results/ws_http_response.png" alt="Wireshark에서 연 12번 HTTP 응답 패킷" width="800">

DNS 응답(24번 패킷)에서 `www.github.com`의 CNAME과 A 레코드를 확인한 화면입니다.

<img src="results/ws_dns_cname.png" alt="Wireshark에서 연 24번 DNS 응답 패킷" width="800">

</details>

### traceroute

`8.8.8.8`까지의 경로입니다. TTL을 1씩 늘린 UDP 프로브와 ICMP 응답을 짝지어 홉 표로 정리합니다. 접속한 곳이 드러나는 3~6번, 9번 홉의 주소는 `x.x.x.x`로 가렸습니다.

```text
[ROUTE] -> 8.8.8.8
  hop  router           rtt1     rtt2     rtt3     ICMP
    1  172.26.144.1     1.0 ms   1.0 ms   0.5 ms   11/0 Time Exceeded
    2  192.168.0.1      4.0 ms   4.0 ms   4.0 ms   11/0 Time Exceeded
    3  x.x.x.x          4.8 ms   4.8 ms   4.3 ms   11/0 Time Exceeded
    4  x.x.x.x          25.7 ms  25.7 ms  25.7 ms  11/0 Time Exceeded
    5  x.x.x.x          3.3 ms   3.3 ms   3.3 ms   11/0 Time Exceeded
    6  x.x.x.x          4.0 ms   4.0 ms   3.9 ms   11/0 Time Exceeded
    7  *                *        *        *        (응답 없음)
    8  *                *        *        *        (응답 없음)
    9  x.x.x.x          4.0 ms   3.7 ms   4.5 ms   11/0 Time Exceeded
   10  112.174.49.17    9.5 ms   10.3 ms  9.5 ms   11/0 Time Exceeded
   11  112.174.84.2     10.3 ms  10.5 ms  8.6 ms   11/0 Time Exceeded
   12  72.14.202.136    32.8 ms  30.2 ms  32.9 ms  11/0 Time Exceeded
   13  108.170.248.179  35.0 ms  35.0 ms  34.7 ms  11/0 Time Exceeded
   14  72.14.233.35     34.4 ms  34.2 ms  35.0 ms  11/0 Time Exceeded
   15  8.8.8.8          31.0 ms  35.0 ms  *        3/3 Port Unreachable (도착)
```

<details>
<summary><b>Wireshark로 연 화면: 첫 번째 UDP 프로브</b></summary>
<br>

TTL 1, 목적지 포트 33434인 첫 프로브입니다. Wireshark도 UDP 체크섬 `0x53af`를 checksum offload로 생긴 미완성 값으로 판단했고, wireshrimp의 `offload` 표시와 같습니다.

<img src="docs/images/ws_traceroute_udp.jpg" alt="Wireshark에서 연 traceroute 첫 번째 UDP 프로브" width="634">

</details>

### 메일 (SMTP · POP3 · IMAP)

직접 만든 [테스트 서버](tools/mail_server.py)와 주고받은 메일입니다. 응용 계층 줄만 옮겼습니다. 비밀번호는 `****`로 가려서 출력합니다.

```text
#12   23:31:25.074523  IN   TCP  172.26.144.1:58499 -> 172.26.151.75:2525  len=60
  [SMTP] DATA
#13   23:31:25.074661  OUT  TCP  172.26.151.75:2525 -> 172.26.144.1:58499  len=91
  [SMTP] 354 End data with <CR><LF>.<CR><LF>
#14   23:31:25.075075  IN   TCP  172.26.144.1:58499 -> 172.26.151.75:2525  len=244
  [SMTP] 메일 내용 190 bytes
           From: a@test.local
           To: b@test.local
           Subject: wireshrimp SMTP test
           Date: Thu, 26 Nov 2026 23:30:00 +0900
           메일 185 bytes, body: 80 bytes
         .
...
#30   23:31:25.158172  IN   TCP  172.26.144.1:58500 -> 172.26.151.75:2110  len=65
  [POP3] PASS ****
...
#47   23:31:25.255157  IN   TCP  172.26.144.1:58501 -> 172.26.151.75:2143  len=76
  [IMAP] A002 LOGIN user ****
```

<details>
<summary><b>Wireshark로 연 화면: 14번 메일 본문</b></summary>
<br>

<img src="docs/images/ws_smtp_data.jpg" alt="Wireshark에서 연 14번 SMTP DATA 패킷" width="800">

</details>

### BitTorrent

두 피어가 파일 조각을 주고받는 과정입니다. handshake에서 양쪽의 `info_hash`가 같은지 확인할 수 있고, 여러 세그먼트로 나뉜 piece는 어디까지 받았는지 표시합니다. 여기도 응용 계층 줄만 옮겼습니다.

```text
#28   23:41:20.250197  IN   TCP  172.26.144.1:59906 -> 172.26.151.75:51413  len=122
  [BT-PEER] handshake
            info_hash: 776eb868db1965d7f24f4f75ee1bc9f195b4c3bf
            peer_id: -WS0001-968f170b29f9
            reserved: 0000000000000000
#30   23:41:20.274542  OUT  TCP  172.26.151.75:51413 -> 172.26.144.1:59906  len=122
  [BT-PEER] handshake
            info_hash: 776eb868db1965d7f24f4f75ee1bc9f195b4c3bf
            peer_id: -TR3000-mhhtrkpqcg8x (Transmission)
            reserved: 0000000000100005 (Extension Protocol, Fast, DHT)
...
#90   23:41:29.284543  IN   TCP  172.26.144.1:59906 -> 172.26.151.75:51413  len=71
  [BT-PEER] request index=0 begin=0 length=16384
#96   23:41:29.784685  OUT  TCP  172.26.151.75:51413 -> 172.26.144.1:59906  len=3054
  [BT-PEER] piece index=0 begin=0 block=16384 bytes
            (다음 세그먼트로 이어짐: 2987/16384 bytes)
```

<details>
<summary><b>Wireshark로 연 화면: 같은 piece</b></summary>
<br>

96번에서 시작한 piece가 세그먼트 3개(96, 97, 99번)에 나뉘어 있고, 마지막 99번에서 끝납니다.

<img src="docs/images/ws_bt_piece.jpg" alt="Wireshark에서 연 99번 BitTorrent piece 패킷" width="800">

</details>

## 구조

```mermaid
flowchart LR
    NIC(["네트워크 인터페이스"]) -->|"AF_PACKET"| CAP["capture.py<br/>캡처, OUT·IN 구분"]
    CAP -->|"Captured"| DEC["decode/<br/>Ethernet, IPv4, TCP, UDP"]
    CAP --> PCAP["pcap.py<br/>pcap 저장"]
    DEC <-->|"parse_app()"| APP["app_*.py<br/>HTTP, DNS, 메일,<br/>BitTorrent, TLS"]
    DEC <-->|"parse_icmp()"| ICMP["icmp.py<br/>ICMP"]
    DEC -->|"PacketInfo"| TCP["tcp_track.py<br/>TCP 연결 추적"]
    DEC -->|"PacketInfo"| ROUTE["route.py<br/>traceroute 홉 표"]
    TCP --> OUT["output.py<br/>화면, 로그"]
    ROUTE --> OUT

    classDef core fill:#0047FF,stroke:#0047FF,color:#ffffff
    classDef proto fill:#0E7490,stroke:#0E7490,color:#ffffff
    class CAP,DEC,PCAP,TCP,OUT core
    class APP,ICMP,ROUTE proto
```

파란색은 김준서, 청록색은 오현근이 맡은 부분입니다.

단계 사이에 주고받는 데이터 형식을 [`models.py`](src/models.py) 한 곳에 정하고, 두 사람은 `parse_app()`·`parse_icmp()`·`RouteTracker`의 입력과 출력만 맞췄습니다. 덕분에 서로의 파일을 기다리지 않고 동시에 개발할 수 있었습니다. 자세한 내용은 [설계 문서](docs/DESIGN.md)에 있습니다.

## 문제 해결

### 정상 패킷인데 UDP 체크섬이 틀리게 나온다

- **원인** 보내는 패킷은 랜카드가 체크섬을 마지막에 채웁니다(checksum offload). 캡처한 시점에는 의사 헤더만 더한 미완성 값이 들어 있습니다.
- **해결** 틀린 값이 의사 헤더 합과 정확히 같으면 `bad`가 아니라 `offload`로 표시합니다.
- **결과** 실제로 깨진 패킷과 아직 계산되지 않은 패킷을 구분합니다. Wireshark도 같은 패킷을 offload로 판단했습니다.

### 다른 인터페이스의 프레임이 섞일 수 있다

- **원인** 소켓을 만들 때 프로토콜을 지정하면, 인터페이스에 `bind`하기 전 잠깐 사이에 다른 인터페이스의 프레임도 받습니다.
- **해결** 프로토콜 0으로 소켓을 만들어 아무것도 받지 않게 한 뒤, `bind`에서 인터페이스와 `ETH_P_ALL`을 함께 지정했습니다.

### BitTorrent 메시지가 여러 TCP 세그먼트에 걸친다

- **원인** piece 메시지는 약 16KB라 한 세그먼트에 담기지 않습니다. 세그먼트마다 처음부터 해석하면 파일 조각을 메시지 머리로 잘못 읽습니다.
- **해결** 데이터를 이어 붙이는 대신 연결의 방향마다 남은 바이트 수를 기억해 다음 메시지의 시작 위치를 찾습니다. 패킷을 놓쳐 경계를 잃으면 자주 나오는 메시지 머리를 찾아 다시 맞춥니다.

### 실제 메일 서비스는 암호화되어 명령이 보이지 않는다

- **해결** SMTP·POP3·IMAP을 평문으로 주고받는 [테스트 서버](tools/mail_server.py)를 `socket`과 `threading`으로 직접 만들었습니다.
- **결과** SMTP로 메일을 보내고 POP3와 IMAP으로 읽는 과정을 모두 캡처해 해석했습니다.

### traceroute 응답이 순서대로 오지 않는다

- **원인** traceroute는 TTL이 다른 프로브를 한꺼번에 보냅니다. 응답 순서가 섞이고, 목적지보다 큰 TTL의 프로브에도 목적지가 응답합니다.
- **해결** ICMP 오류 안에 담긴 원본 헤더에서 목적지 IP와 포트를 꺼내 프로브와 짝짓고, 목적지가 처음 응답한 홉에서 표를 끝냅니다.

## 검증

**Wireshark와 필드 단위로 대조했습니다.** 저장한 pcap을 tshark로 해석해 같은 번호의 패킷끼리 자동으로 비교했습니다.

| 대조 항목 | 결과 |
|---|---|
| HTTP·DNS 캡처 34개 패킷의 필드 664개 | 654개 일치. 다른 10개는 모두 DNS 요약줄이었고 이후 수정 ([대조 기록](results/http_wireshark_check.txt)) |
| 수정 후 DNS 요약줄, 레코드 타입 34가지 | 33가지 일치. 나머지 하나는 일부러 깨뜨린 데이터 |
| pcap 3개의 상대 Seq/Ack 188개 | 모두 일치. 캡처 전에 열린 연결에서 1씩 작게 나오던 문제를 고친 결과 |

**단위 테스트 325개**가 정상 패킷과 짧거나 깨진 패킷을 함께 확인합니다. GitHub Actions가 PR과 `main` push마다 Python 3.10과 3.12에서 문법 검사, 외부 라이브러리 사용 여부, 단위 테스트를 실행합니다.

## 실행 방법

Ubuntu 22.04 이상과 Python 3.10 이상이 필요합니다. Windows에서는 WSL2나 VirtualBox(브리지 모드)를 사용합니다. 설치할 패키지는 없고, raw socket을 열기 위해 `sudo`로 실행합니다.

```bash
git clone https://github.com/Wireshrimp-2026/wireshrimp.git
cd wireshrimp
sudo python3 -m src.main --iface eth0 --proto http,dns
```

인터페이스 이름은 `ip -br link`로 확인합니다. 다른 터미널에서 트래픽을 만들면 결과가 나오고, `Ctrl+C`로 종료합니다.

```bash
curl -4 http://neverssl.com
dig @8.8.8.8 example.com A
```

<details>
<summary><b>전체 옵션</b></summary>
<br>

| 옵션 | 설명 |
|---|---|
| `--iface` | 캡처할 인터페이스 (필수) |
| `--proto` | `http,dns,smtp,pop3,imap,traceroute,bittorrent,tls,all` 중 쉼표로 구분 (기본 `all`) |
| `--host` | 이 IP와 주고받은 패킷만 표시 (DNS는 예외) |
| `--port` | 포트 재지정. 예: `smtp=2525,pop3=2110,imap=2143` |
| `--hex` | 원본 바이트 hex 덤프도 출력 |
| `--log` | 화면 출력을 파일에도 저장 |
| `--pcap` | 캡처한 프레임을 pcap으로 저장 (Wireshark로 열 수 있음) |
| `--count` | N개 패킷을 받으면 종료 |

</details>

<details>
<summary><b>프로토콜별 트래픽 만들기</b></summary>
<br>

| 프로토콜 | 명령 |
|---|---|
| HTTP | `curl -4 http://neverssl.com` |
| DNS | `dig @8.8.8.8 example.com A` · `dig +tcp @8.8.8.8 example.com` |
| SMTP · POP3 · IMAP | 다른 PC에서 `tools/mail_server.py` 실행 후 `curl smtp://…` · `curl pop3://…` · `curl imap://…` |
| traceroute | `traceroute -4 neverssl.com` · `sudo traceroute -4 -I neverssl.com` |
| BitTorrent | `transmission-cli -et -w /tmp/bt ubuntu-…-desktop-amd64.iso.torrent` (암호화 끔) |

자세한 명령은 [설계 문서 8장](docs/DESIGN.md#8-트래픽-발생과-시연-절차)에 있습니다.

</details>

<details>
<summary><b>테스트 실행</b></summary>
<br>

```bash
python3 -m unittest discover -s tests -t .
```

raw socket 캡처는 root 권한과 실제 인터페이스가 필요해 단위 테스트에 포함하지 않았습니다.

</details>

<details>
<summary><b>폴더 구조</b></summary>
<br>

```text
wireshrimp/
├─ src/
│  ├─ main.py            실행 시작점, 옵션
│  ├─ models.py          단계 사이 데이터 형식
│  ├─ capture.py         AF_PACKET 캡처
│  ├─ pcap.py            pcap 저장
│  ├─ output.py          화면·로그 출력
│  ├─ tcp_track.py       TCP 연결 추적
│  ├─ route.py           traceroute 홉 표
│  └─ decode/
│     ├─ __init__.py     계층 파서 합치기
│     ├─ link_ip.py      Ethernet, IPv4
│     ├─ transport.py    TCP, UDP
│     ├─ app_select.py   응용 프로토콜 판별
│     ├─ app_http.py     HTTP
│     ├─ app_dns.py      DNS
│     ├─ app_mail.py     SMTP, POP3, IMAP
│     ├─ app_bt.py       BitTorrent
│     ├─ app_tls.py      TLS 레코드 헤더
│     └─ icmp.py         ICMP
├─ tools/mail_server.py  평문 메일 테스트 서버
├─ tests/                단위 테스트
├─ results/              HTTP·DNS 캡처 로그, Wireshark 대조 화면
└─ docs/                 설계 문서(DESIGN.md), 이미지
```

</details>

## 한계와 개선 방향

- **IPv6 미지원** IPv4만 해석합니다. IPv6 기본·확장 헤더와 ICMPv6 해석이 필요합니다.
- **TCP 재조립 없음** HTTP 헤더가 여러 세그먼트로 나뉘면 받은 만큼만 해석합니다. 연결마다 버퍼를 두고 Seq 순서로 이어 붙이면 해결할 수 있습니다.
- **암호화된 내용** HTTPS처럼 TLS로 보호된 데이터는 해석하지 않습니다.

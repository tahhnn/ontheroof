# Lộ trình đọc hiểu dự án SIEM-raw

Viết ngày 01/12/2026, bám theo báo cáo `Bao-cao-do-an-SIEM-raw.docx` bản 4 chương. Mỗi tầng gồm ba phần:
- **Đọc gì:** mục trong báo cáo và tệp trong repo cần mở.
- **Phải hiểu:** danh sách để tự đánh dấu. Mỗi ô phải tự giải thích được bằng lời của mình, không nhìn tài liệu.
- **Tự kiểm tra:** câu hỏi kiểu hội đồng. Trả lời chưa được thì quay lại đọc.

Đọc theo thứ tự từ tầng 0. Tầng sau cần tầng trước. Tầng 10 (các con số) và tầng 11 (điểm dễ bị hỏi vặn) nên đọc lại nhiều lần trước buổi bảo vệ.

---

## Tầng 0. Cả dự án trong 5 câu

Phải nói trôi chảy được 5 câu này trước khi đi tiếp:

1. **Bài toán:** doanh nghiệp vừa và nhỏ (SMB) không có đội an ninh, không có tiền mua SIEM thương mại, chỉ có một người IT kiêm nhiệm. Log nằm rải rác trên từng máy nên khi bị tấn công không ai biết.
2. **Đã làm:** dựng một SIEM trên **Wazuh 4.9.2** chạy Docker một máy. Tự viết thêm hai phần:
   - (a) decoder và luật cho log ứng dụng ERP nội bộ;
   - (b) một **engine tương quan bằng Python** để ghép nhiều sự kiện thành một chuỗi tấn công.
3. **Ba lớp phát hiện:**
   - lớp 1 là luật có sẵn của Wazuh;
   - lớp 2 là luật tự viết;
   - lớp 3 là engine tương quan. Lớp này đọc lại alert của lớp 1–2 và ghép thành chuỗi.
4. **Đã chứng minh:** chạy liên tục trên VPS từ 18/10/2026.
   - Không có cảnh báo giả nào ở lớp 3 (FP = 0).
   - Phát hiện đủ các kịch bản tấn công tự viết (Recall 6/6, sau đó 7/7).
   - Gộp 44 alert rời rạc thành 7 alert có ngữ cảnh.
   - Tự chặn IP kẻ tấn công trong 600 giây.
5. **Giới hạn thật:** số liệu đo trên log nền và kịch bản do chính đồ án sinh ra, quy mô 3 máy container. Như vậy mới chứng minh được chuỗi xử lý chạy thông suốt, chưa chứng minh được khả năng bắt tấn công thật.

---

## Tầng 1. Kiến thức nền (Chương 1, mục 1.1 – 1.7)

**Đọc gì:**
- Báo cáo mục 1.1 – 1.7.
- `docs/giao-trinh-hieu-he-thong.md`, Chương 5 (lý thuyết nền).
- Cùng tệp đó, Chương 1 (decoder) và Chương 2 (rule), phần "Nguyên lý".

**Phải hiểu:**

*SIEM là gì*
- [ ] SIEM = SIM (lưu trữ, tra cứu, báo cáo dài hạn) + SEM (theo dõi, tương quan, cảnh báo gần thời gian thực).
- [ ] Gom log về một chỗ mới chỉ là điều kiện. Giá trị thật là biến hàng nghìn dòng log thành vài cảnh báo một người đọc kịp.
- [ ] **Năm chức năng** và thành phần nào làm chức năng đó (Bảng 1.1):

  | Chức năng | Thành phần trong dự án |
  |---|---|
  | Thu thập | agent qua cổng TCP 1514, syslog qua cổng UDP 514 |
  | Chuẩn hoá | decoder |
  | Tương quan | rule có frequency và engine Python |
  | Cảnh báo | alert từ level 3 và active response |
  | Lưu trữ | Indexer |

- [ ] **Vòng đời log 6 bước:** sinh, thu, chuẩn hoá, phân tích, lưu, xoá. Bước **xoá chưa làm** vì chưa có ISM, và đây là một hạn chế.
- [ ] **Phân biệt 4 loại sản phẩm (Bảng 1.3):**
  - Log management chỉ lưu và tìm, không phát hiện.
  - SIEM có thêm tương quan và cảnh báo.
  - XDR thiên về endpoint và phản ứng sâu trên endpoint.
  - SOAR điều phối playbook, không tự phát hiện.
- [ ] Dự án là **SIEM**, không phải XDR. Active response chỉ là "mầm SOAR".

*MITRE ATT&CK*
- [ ] Ba cấp: Tactic (mục tiêu), Technique (cách làm, ví dụ T1110), Sub-technique (biến thể, ví dụ T1110.003).
- [ ] Gắn luật vào ATT&CK để đo được **độ phủ** theo ngôn ngữ chung của ngành.
- [ ] Thuộc **8 kỹ thuật** dự án tự gắn (Bảng 1.4): T1110, T1110.003, T1046, T1078, T1098, T1543, T1565.001, T1567. Biết mỗi mã ứng với luật nào.
- [ ] Biết dự án **chưa phủ** Execution, Lateral Movement và phần lớn Persistence. Lý do: không có EDR trên endpoint.

*Wazuh bên trong*
- [ ] Bốn thành phần: Agent, Manager, Indexer (OpenSearch), Dashboard.
- [ ] Tiến trình trong manager:
  - `wazuh-remoted`: nhận log;
  - `wazuh-authd`: đăng ký agent;
  - `wazuh-analysisd`: decoder và rule;
  - Filebeat: đẩy alert sang Indexer.
- [ ] **Ba giai đoạn xử lý một dòng log:**
  - pre-decoding: tách giờ, tên máy, tên chương trình;
  - decoding: bóc trường;
  - rule matching.

  Decoder hỏng thì luật **im lặng, không báo lỗi**. Đây là lý do mọi luật phải test bằng log mẫu.
- [ ] Level 0 – 15. Level 0 dùng làm luật gốc và không sinh alert. `log_alert_level = 3` nghĩa là sự kiện từ level 3 trở lên mới thành alert.
- [ ] **Ba cơ chế gom nhóm:**
  - `if_sid`: quan hệ cha–con, luật con chỉ xét khi cha khớp;
  - `if_matched_sid` + `frequency` + `timeframe`: đếm số lần luật khác đã khớp trong cửa sổ thời gian;
  - `same_source_ip`, `same_user`, `same_field`, `different_field`: ràng buộc các sự kiện được đếm.
- [ ] **Giới hạn của luật Wazuh**, và đây chính là lý do có lớp 3:
  - chỉ một `if_matched_sid`;
  - không ràng buộc được thứ tự nhiều loại sự kiện;
  - cửa sổ chỉ cỡ vài phút;
  - trạng thái nằm trong RAM;
  - không đếm được "số giá trị khác nhau".
- [ ] **Trường tĩnh và trường động:**
  - Trường tĩnh (srcip, dstuser, srcuser, status, url, id, action, data, extra_data…) phải gọi bằng thẻ riêng như `<srcip>`. Dùng `<field name=...>` sẽ báo lỗi "is static".
  - Trường tự đặt là trường động.
  - Dự án thêm tiền tố `erp.` cho trường nghiệp vụ để chắc chắn là trường động. Trên Indexer, các trường này nằm ở `data.erp.*`.

*OpenSearch aggregation* (không hiểu phần này thì không đọc được engine)
- [ ] `terms`: gom nhóm theo giá trị một trường.
- [ ] `min` / `max`: mốc thời gian sớm nhất và muộn nhất trong nhóm.
- [ ] `top_hits`: lấy vài tài liệu mẫu làm bằng chứng.
- [ ] `min_doc_count`: chỉ trả nhóm có ít nhất N tài liệu, tức là lọc ngưỡng ngay trên Indexer.
- [ ] `size: 0`: không kéo tài liệu về, chỉ lấy kết quả đếm.
- [ ] Tham số `size` của `terms` giới hạn số nhóm; nhóm thừa bị **bỏ mà không báo**. Engine đặt `MAX_BUCKETS = 500`.

*Đặc thù SMB (Bảng 1.6)*
- [ ] Mỗi ràng buộc dẫn đến một quyết định thiết kế:
  - chi phí 0 nên chỉ dùng mã nguồn mở;
  - không có SOC nên FP/ngày là chỉ số quan trọng nhất;
  - chỉ có một máy chủ nên chạy một node, `replicas: 0`, không HA;
  - không ai trực 24/7 nên cần active response;
  - có ứng dụng riêng nên phải tự viết decoder.

**Tự kiểm tra:**
- Vì sao alert "đăng nhập thành công" (level 3) vẫn thành alert, còn luật 100200 (level 2) thì không?
- `different_field` khác "đếm số giá trị khác nhau" ở chỗ nào? (Ví dụ A, B, A, B ở mục 2.6.2.)
- Vì sao không dùng accuracy? (Câu này để dành cho tầng 8.)

---

## Tầng 2. Bài toán và mô hình lab (mục 1.8 – 1.13)

**Đọc gì:**
- Báo cáo mục 1.8 – 1.13.
- `docker/agents/` (Dockerfile, `scripts/app-logger.py`, `config/erp01-localfile.xml`, `config/fim-realtime.xml`).
- `docker/attacker/scripts/`.

**Phải hiểu:**
- [ ] Dự án **không khảo sát doanh nghiệp thật** mà dựng **doanh nghiệp mẫu** trong lab để lặp lại được mọi phép thử.
- [ ] **Các máy trong lab (Bảng 1.7):**

  | Máy | Vai trò | Cách thu log |
  |---|---|---|
  | erp01 | máy chủ ERP | agent đọc `/var/log/erpapp/app.log` |
  | fs01 | file server | FIM realtime trên `/etc/erpapp` |
  | pc01 | máy trạm | agent mặc định |
  | fw01 | firewall | không có máy thật, log iptables gửi qua syslog UDP 514 |
  | attacker (172.19.0.9) | máy tấn công | chỉ dùng khi diễn tập |

- [ ] Biết **container là gì** và vì sao "máy" trong lab là container Ubuntu 22.04 chứ không phải máy ảo.
- [ ] **app-logger** chạy trong erp01, sinh log nghiệp vụ **lành tính** theo nhịp ngày/đêm.
  - Chỉ sinh vào **ngày thường, giờ hành chính**; cuối tuần không có hoạt động.
  - Đã kiểm tra trước bằng `--audit` để chắc không tự kích hoạt luật tấn công.
  - Đây là "log nền" dùng để đo cảnh báo giả.
- [ ] **Lỗi tzdata:** image thiếu gói `tzdata` nên container chạy giờ UTC.
  - Hậu quả: suốt 18/10 – 22/11, log "giờ hành chính" thực ra rơi vào 14:30 – 24:00 giờ Việt Nam, và đăng nhập buổi tối bị gắn 100122 (đăng nhập ngoài giờ).
  - Đã sửa 22/11 lúc 20:45.
  - Lỗi này ảnh hưởng tới số liệu ở mục 4.5 và 4.7. Rất hay bị hỏi.
- [ ] **4 loại log ERP** và từng trường của mỗi loại:
  ```
  AUTH   result=FAILED user=... srcip=... reason=... path=...
  EXPORT rows=25000 module=customer user=... srcip=... file=...
  PERM   action=grant role=admin target=ketoan1 user=... srcip=...
  TXN    action=update_price order=... old=... new=... user=... srcip=...
  ```
- [ ] **5 nhóm rủi ro và luật bắt từng nhóm (Bảng 1.8):**
  - chiếm tài khoản;
  - mã độc;
  - rò rỉ dữ liệu;
  - gian lận nội bộ;
  - dò quét từ ngoài.
- [ ] **So sánh 5 giải pháp (Bảng 1.9):** Wazuh, Graylog, ELK, Security Onion, Splunk Free.
  - Vì sao chọn Wazuh: gom sẵn agent, ruleset, FIM, SCA, phát hiện lỗ hổng và active response trong một sản phẩm, nên người vận hành phải học ít thứ hơn.
- [ ] **Hai phần Wazuh còn thiếu nên phải tự viết:**
  - decoder cho log riêng;
  - tương quan theo thứ tự và đếm số giá trị khác nhau.
- [ ] **Yêu cầu chức năng CN01 – CN08 và phi chức năng PCN01 – PCN07.** Biết mỗi yêu cầu được đáp ứng bởi cái gì. Ví dụ: PCN07 "không alert trùng" được đáp ứng bằng `_id` tất định.
- [ ] Phát hiện lỗ hổng (Vulnerability Detector) **bị tắt trên VPS** vì dữ liệu CVE chiếm khoảng 19 GB đĩa.

**Tự kiểm tra:**
- Log nền là gì, ai sinh ra, vì sao phải kiểm tra bằng `--audit`?
- Vì sao cuối tuần đo được 0 alert, và vì sao con số đó ít ý nghĩa?
- Nếu hội đồng hỏi "đã khảo sát doanh nghiệp nào chưa", trả lời thế nào?

---

## Tầng 3. Kiến trúc và đường đi của một dòng log (2.1 – 2.3, 2.7)

**Đọc gì:**
- Báo cáo mục 2.1, 2.2, 2.3, 2.7.
- `docker/single-node/docker-compose.yml`, `docker/single-node/config/wazuh_manager/ossec.conf`.
- `docs/adr/0001-kien-truc-tong-the.md`.
- `docs/giao-trinh-hieu-he-thong.md`, Chương 0. Đây là phần quý nhất của tệp: truy vết một dòng log qua 10 chặng.

**Phải hiểu:**
- [ ] **4 container (Bảng 2.1)** và cổng của từng cái:

  | Container | Cổng | Ghi chú |
  |---|---|---|
  | manager | 1514/tcp (agent gửi log), 1515/tcp (agent đăng ký), 514/udp (syslog), 55500→55000 (API) | |
  | indexer | 9200 | |
  | dashboard | 443→5601 | |
  | correlator | không mở cổng | chỉ gọi ra Indexer |

  Cách đọc `55500→55000`: cổng 55500 trên máy chủ chuyển vào cổng 55000 trong container.
- [ ] **Vì sao correlator là container riêng**, không nhúng vào manager:
  - luật YAML độc lập với XML của Wazuh;
  - sửa ngưỡng không cần khởi động lại manager;
  - mã Python ngắn, giải thích được từng dòng;
  - chỉ phụ thuộc hai thư viện `requests` và `PyYAML`.
- [ ] `depends_on` của Docker chỉ chờ container *khởi động*, không chờ dịch vụ *sẵn sàng*. Vì vậy correlator tự chờ Indexer tối đa 30 lần × 10 giây.
- [ ] **Ba lớp phát hiện (Bảng 2.2):** mỗi lớp nằm ở đâu, bắt được gì, giới hạn gì.
  - Lớp 3 chạy theo chu kỳ 60 giây, không phải thời gian thực.
  - Phép so sánh dễ nhớ: lớp 1 là cảm biến có sẵn của nhà sản xuất, lớp 2 là cảm biến lắp thêm, lớp 3 là người bảo vệ ghép các sự kiện rời rạc thành câu chuyện.
- [ ] **Ba đường vào của log:**
  - agent: mã hoá, đăng ký có mật khẩu trên VPS;
  - syslog UDP: không xác thực, IP nguồn giả mạo được, chỉ lọc bằng `allowed-ips`;
  - agent đọc tệp log ERP: khối `erp01-localfile.xml`.
- [ ] **Hai index:**
  - `wazuh-alerts-*`: alert lớp 1–2, Filebeat ghi vào;
  - `siem-correlated-YYYY.MM.DD`: alert lớp 3, correlator ghi vào.
- [ ] Indexer chạy một node, `number_of_replicas: 0`, heap 1 GB.
- [ ] **Chưa có ISM** nên index tăng mãi.
- [ ] **Tự vẽ được trên giấy** đường đi của một dòng `AUTH result=FAILED`:
  1. app-logger ghi vào `app.log` trên erp01;
  2. agent đọc dòng log và gửi qua 1514;
  3. remoted nhận;
  4. analysisd chạy decoder `erpapp-auth` rồi luật 100111;
  5. alert ghi ra `alerts.json`;
  6. Filebeat đẩy sang `wazuh-alerts-*`;
  7. correlator truy vấn 60 giây một lần;
  8. nếu thoả luật thì correlator ghi vào `siem-correlated-*`;
  9. dashboard hiển thị.

**Tự kiểm tra:**
- Indexer tắt thì lớp nào còn chạy, lớp nào chết?
- Vì sao syslog UDP không an toàn bằng agent, và dự án giảm rủi ro đó thế nào?

---

## Tầng 4. Lớp 2: decoder, luật tự viết, active response (2.4, 2.5, Phụ lục B)

**Đọc gì:**
- Báo cáo mục 2.4, 2.5, Phụ lục B.
- `custom/decoders/local_decoder.xml` (59 dòng; đọc hết).
- `custom/rules/local_rules.xml` (363 dòng; đọc hết, từng luật).
- `docs/hai-tang-rule.md`.

**Decoder — phải hiểu:**
- [ ] Gồm 1 decoder cha `erpapp` (khớp `program_name ^erpapp$`) và 4 decoder con: `erpapp-auth`, `erpapp-export`, `erpapp-perm`, `erpapp-txn`.
- [ ] Mỗi decoder con **bắt buộc có `<prematch>`**. Thiếu thì chỉ decoder con đầu tiên chạy (lỗi số 3 của Bảng 3.4).
- [ ] `offset="after_parent"`: so khớp phần còn lại sau phần decoder cha đã khớp.
- [ ] `<regex>` có nhóm `( )`, còn `<order>` đặt tên cho từng nhóm theo thứ tự. Ví dụ `status, dstuser, srcip, erp.reason, url`.
- [ ] Tự bóc tay được một dòng AUTH ra các trường.

**Luật — phải hiểu từng luật** (ID và level lấy từ tệp thật):

| ID | Level | Làm gì | Chi tiết nhỏ cần nhớ |
|---|---|---|---|
| 100100 | 0 | luật gốc erpapp | level 0 nên không sinh alert |
| 100103–100106 | 2 | dòng đã decode, không bất thường | 4 luật, mỗi loại log một luật |
| 100101 | 1 | dòng erpapp **không** decode được | level phải **thấp hơn** 100110, vì luật anh em được thử theo **level giảm dần** |
| 100102 | 7 | 5 lần 100101 trong 300 giây | báo "định dạng log đã đổi", chống mất phát hiện mà không ai biết |
| 100110 | 3 | đăng nhập thành công | so khớp neo `^OK$` (lỗi số 6: NOTOK từng bị coi là OK) |
| 100111 | 5 | đăng nhập thất bại | neo `^FAILED$` |
| 100120 | 10 | dò mật khẩu: 6 lần 100111 trong 120 giây | `same_source_ip` + `same_user`; có active response |
| 100121 | 10 | rải mật khẩu: 8 lần trong 300 giây | `same_source_ip` + `different_field dstuser` |
| 100122 | 6 | đăng nhập ngoài giờ, ngày thường | `<time>10:30 - 00:30</time>` là **giờ UTC**, tức 17:30 – 07:30 giờ Việt Nam |
| 100123 | 6 | đăng nhập cuối tuần | khi luật con khớp, alert mang ID con chứ **không** mang 100110 |
| 100130 | 5 | xuất module nhạy cảm | |
| 100131 | 10 | xuất từ 10.000 dòng | `type="pcre2"` `^[1-9][0-9]{4,}$`; `os_regex` không hiểu `[1-9]` (lỗi số 7, `rows=00012`) |
| 100140 / 100141 | 8 / 12 | cấp quyền / cấp quyền admin | |
| 100150 | 7 | sửa giá đơn hàng | dấu hiệu gian lận |
| 100200 | 2 | luật gốc firewall | **không được để level 0**, vì sự kiện level 0 không được lưu để đếm (lỗi số 4) |
| 100220 | 10 | quét cổng: 15 lần bị chặn trong 60 giây | `same_source_ip`; có active response |
| 100300 | 0 | tắt alert rootcheck 510 giả trên `/bin/diff`, `/usr/bin/diff` | 438 alert giả trong 30 ngày; chính là "khoảng 12 alert mỗi ngày cuối tuần" |
| 100900–100903 | 0/10/12/14 | nhận alert tương quan gửi ngược | mặc định **chưa bật** |

- [ ] **Dải ID:**
  - 1001xx: ERP;
  - 1002xx: thiết bị mạng;
  - 1003xx: tinh chỉnh luật có sẵn;
  - 1009xx: đường quay ngược.
- [ ] Tổng cộng **25 luật**.
- [ ] Vì sao `<time>` phải trừ 7 giờ: lỗi số 8, từng sinh 469 alert sai.

**Active response — phải hiểu** (mục 2.5.4; phần này mới làm ngày 22/11):
- [ ] `firewall-drop` chặn IP nguồn trong **600 giây**, rồi tự gỡ.
- [ ] Trước 22/11 lệnh **chạy nhưng thất bại** vì không có `iptables`. Wazuh vẫn sinh **alert 651** nên **alert 651 không chứng minh IP đã bị chặn**. Đây là chi tiết dễ được khen nếu tự nói ra.
- [ ] **Ba thay đổi của bản sửa:**
  - (1) cài `iptables` và cấp quyền `NET_ADMIN`; quyền này chỉ tác động trong network namespace của container, không đụng firewall VPS;
  - (2) 100120 dùng `location local` (chặn tại erp01), còn 100220 dùng `location all` vì alert quét cổng thuộc agent 000 là manager;
  - (3) `white_list` các IP hạ tầng để không tự chặn chính mình.
- [ ] **Agent khởi động lại thì mọi lệnh chặn bị gỡ.** Lần thử đầu, IP bị gỡ sau khoảng 2 phút vì lý do này.
- [ ] Kết quả kiểm chứng:
  - 22/11: add lúc 23:45:35, delete lúc 23:55:36;
  - demo 26/11: chặn lúc 09:12:49, gỡ lúc 09:22:50.
- [ ] **Bẫy cấu hình trên VPS:** manager đọc `ossec.vps.conf`, không đọc `ossec.conf`. Sửa `ossec.conf` mà không sinh lại `ossec.vps.conf` thì manager vẫn chạy cấu hình cũ.

**Tự kiểm tra:**
- Một dòng `AUTH result=OK` vào lúc 20:00 thứ Ba sẽ ra alert ID nào? Còn lúc 10:00 Chủ nhật?
- Vì sao 100101 level 1 mà không phải level 5?
- Nếu ứng dụng ERP đổi định dạng log thì dashboard trông thế nào, và luật nào cứu?

---

## Tầng 5. Lớp 3: engine tương quan (2.6, Phụ lục C), phần tự viết nhiều nhất

**Đọc gì:**
- Báo cáo mục 2.6.
- `correlation/rules/smb_attack_chain.yml` (140 dòng).
- `correlation/siem_correlator/engine.py` (268 dòng; đọc kỹ nhất).
- Lướt `rules.py`, `sinks.py`, `__main__.py`, `config.py`, `indexer.py`, `tests/test_engine.py`.
- `docs/giao-trinh-hieu-he-thong.md`, Chương 3.

**Phải hiểu:**
- [ ] **Vì sao cần tầng luật thứ hai (Bảng 2.6):**
  - Wazuh xử lý *từng dòng log*, thời gian thực, trạng thái giữ trong RAM vài giây.
  - Engine đọc lại *alert đã sinh*, chạy định kỳ, nhìn lại lịch sử 15 phút – 2 giờ, thấy mọi nguồn.
- [ ] **Ba kiểu luật:**
  - `threshold`: đếm số alert theo khoá (`group_by`) trong cửa sổ;
  - `distinct`: đếm số **giá trị khác nhau** của một trường. Wazuh không làm được việc này: `different_field` chỉ so với lần liền trước, nên dãy A, B, A, B vẫn đủ ngưỡng còn A, A, B, C bị ngắt;
  - `sequence`: nhiều giai đoạn theo thứ tự trên cùng `join_field`.
- [ ] **join_field quyết định tất cả.** Alert nào thiếu trường đó thì giai đoạn không bao giờ ghép được, và luật **im lặng**. Ví dụ: alert Windows để IP ở `data.win.eventdata.ipAddress` chứ không ở `data.srcip`.
- [ ] **Hàm `_clause`** trong `engine.py` dịch YAML thành truy vấn:
  - danh sách thành `terms`;
  - chuỗi có `*` hoặc `?` thành `wildcard`;
  - hậu tố `__gte`, `__lte`, `__gt`, `__lt` thành `range`;
  - còn lại thành `term`.
- [ ] Mỗi luật chạy trên cửa sổ `[now − window, now)`.
  - Phép đếm được đẩy xuống Indexer bằng `terms` + `min_doc_count`, với `size: 0`.
  - Với luật sequence, mỗi giai đoạn tốn **một** truy vấn và lấy `min`/`max` của `@timestamp`.
- [ ] **Điều kiện thứ tự:** `first[i] ≤ last[i+1]`, tức giai đoạn trước *bắt đầu* trước khi giai đoạn sau *kết thúc*.
  - Không dùng `last[i] ≤ first[i+1]` vì kẻ tấn công thường vẫn dò mật khẩu tiếp sau khi đã vào được.
  - **Điểm yếu đã tự nhận:** điều kiện lỏng nên có thể sinh critical giả. Ví dụ nhân viên đăng nhập 09:05, xuất 09:10 và 09:20, gõ sai 3 lần lúc 09:30, đăng nhập lại 09:50. Phương án sửa (tầng xác minh bằng con trỏ thời gian) **chưa làm**.
- [ ] **`_id` tất định:** `bucket = floor(first_seen / window)` và `_id = sha1("rule_id|key|bucket")`.
  - Correlator quét 60 giây một lần mà cửa sổ dài tới 7200 giây, nên các lần quét chồng lên nhau. Cùng `_id` thì ghi đè, không nhân bản alert.
  - `_id` neo theo **sự kiện sớm nhất**, không theo giờ quét.
  - Có 2 unit test bảo vệ việc này.
- [ ] **Hệ quả của `_id` tất định:** `@timestamp` của alert tương quan **trôi theo giờ quét**. Vì vậy MTTD phải đo từ log của correlator, không đo bằng `@timestamp`.
- [ ] **7 luật (Bảng 2.8):** thuộc kiểu, cửa sổ, khoá và mức của từng luật.

  | Luật | Kiểu | Cửa sổ | Khoá | Mức |
  |---|---|---|---|---|
  | brute_force_then_success | sequence | 30 phút | srcip | critical |
  | account_takeover_to_exfil | sequence | 1 giờ | dstuser (≥3 thất bại → thành công → xuất) | critical |
  | impossible_travel | distinct | 15 phút | dstuser (≥3 IP) | high |
  | scan_then_login_attempt | sequence | 1 giờ | srcip | high |
  | privilege_then_config_change | sequence | 2 giờ | agent.name (cấp admin → FIM) | high |
  | noisy_agent_high_severity | threshold | 15 phút | agent.name (≥20 alert level ≥10) | medium |
  | mass_data_export_by_user | threshold | 30 phút | dstuser (≥5 lần xuất) | high |

- [ ] `impossible_travel` thực ra **chỉ đếm số IP**, không dùng dữ liệu địa lý.
- [ ] Nhánh luật cho SSH và Windows (5710, 5715, 40112, 60106…) mới ánh xạ theo tài liệu.
  - SSH đã chạy thật ngày 22/11 và 26/11: 40112 cùng `brute_force_then_success` được kích hoạt.
  - Windows **chưa kiểm chứng**.
- [ ] **Lỗi 100122/100123:**
  - Ban đầu luật chỉ coi 100110 là "đăng nhập thành công", nên ngoài giờ không ghép được chuỗi.
  - Sửa ngày 20/11 bằng cách thêm 100122 và 100123 vào bộ lọc của 4 luật.
  - Thêm test thứ 9 `test_dang_nhap_thanh_cong_gom_ca_ngoai_gio`.
- [ ] **6 module và vai trò từng module (Bảng 2.7):**
  - `config.py`: đọc biến môi trường;
  - `indexer.py`: client REST;
  - `rules.py`: nạp và kiểm tra YAML;
  - `engine.py`: chạy ba kiểu luật, sinh `Finding`;
  - `sinks.py`: `IndexerSink`, và `ManagerSink` (mặc định tắt);
  - `__main__.py`: vòng lặp, cờ `--once`, `--dry-run`.
- [ ] Tổng 671 dòng. Biết các biến môi trường chính: `INDEXER_URL`, `RULES_PATH`, `POLL_INTERVAL`, `MANAGER_SOCKET`…
- [ ] **Hàm trong `engine.py` cần biết tên:**
  - `_clause`, `build_filter`;
  - `CorrelationEngine._run_threshold`, `_run_distinct`, `_stage_buckets`, `_run_sequence`, `run`;
  - `Finding.doc_id`, `Finding.anchor`.

**Tự kiểm tra:**
- Giải thích bằng lời luật `account_takeover_to_exfil`, rồi chỉ trong YAML từng dòng.
- Vì sao chạy lại correlator 10 lần trên cùng sự cố vẫn chỉ có 1 alert?
- Vì sao kịch bản impossible-travel chỉ lớp 3 bắt được?

---

## Tầng 6. Triển khai và vận hành (Chương 3)

**Đọc gì:**
- Báo cáo Chương 3.
- `scripts/deploy.sh`, `vps-deploy.sh`, `docker/single-node/docker-compose.vps.yml`.
- `docs/runbook-deploy.md`, `docs/so-tay-van-hanh.md`.
- `data/results/deploy-log.md`.

**Phải hiểu:**
- [ ] `vm.max_map_count=262144`: Indexer dùng mmap, giá trị mặc định thấp làm container bật rồi tắt liên tục. Đây là thiết lập của **nhân máy chủ**, không phải của container.
- [ ] Trên VPS: thêm swap 4 GB, giới hạn log container (`max-size 50m`, `max-file 3`).
- [ ] `deploy.sh` = sinh chứng chỉ + `compose up` + `securityadmin.sh`. Thiếu `securityadmin.sh` thì mọi request trả về **503 "Security not initialized"**.
- [ ] Mount qua `/wazuh-config-mount/` vì `/var/ossec/etc` là named volume. Bind-mount tệp vào trong volume đó làm manager chết với lỗi `ar.conf`.
- [ ] **Bảng 3.2** gồm các mục cấu hình trong `ossec.conf`:
  - `remote`, `auth`;
  - `log_alert_level 3`, email tắt;
  - syscheck (FIM) 43200 giây + realtime;
  - rootcheck, sca;
  - vulnerability-detection tắt;
  - active-response.
- [ ] Cài agent Linux (`dpkg` với 3 biến môi trường) và Windows (`msiexec`). Kiểm tra bằng `agent_control -l`.
- [ ] **`wazuh-logtest`** là analysisd chạy tương tác, không cần agent hay Indexer.
  - `test_rules.sh` là kiểm thử hồi quy.
  - `negative_rule_test.sh` kiểm thử âm tính: những dòng **không được** khớp. Script thoát mã 1 khi sai nên đưa được vào CI.
- [ ] **15 vấn đề ở Bảng 3.4**: thuộc cả ba cột hiện tượng, nguyên nhân, cách sửa. Đây là phần chứng minh bạn *tự làm*. Ít nhất phải kể trôi được các lỗi 3, 4, 6, 7, 8, 9, 13.
- [ ] **Lớp cấu hình VPS:**
  - `docker-compose.vps.yml` (bật qua `COMPOSE_FILE`) bind cổng quản trị và 514 vào `127.0.0.1`, truy cập qua **SSH tunnel**.
  - Không dùng UFW vì Docker tự chèn chain iptables đi trước UFW.
- [ ] **Các giai đoạn triển khai A → K** và nhật ký ngày 18/10 (Bảng 3.6):
  - 20:19 đĩa đầy 100%;
  - 20:40:10 đặt lại mốc bắt đầu cửa sổ đo FP.
- [ ] **`health_snapshot.sh`** chạy 30 phút một lần. Ngưỡng cần xử lý ngay:
  - số agent Active giảm;
  - `app_logger=0`;
  - heap > 85%;
  - đĩa > 80%;
  - số lần khởi động lại container tăng.
- [ ] **Dashboard** sinh bằng `build_dashboard.py`. Có hai lỗi khi import:
  - lỗi 422 do `migrationVersion`;
  - bảng mất cột tên do dùng schema `segment` thay vì `bucket`.
- [ ] **Những việc làm sau 20/11 (Chương 3 chưa có bảng riêng):**
  - sửa tzdata;
  - cài iptables, `NET_ADMIN`;
  - bật FIM realtime trên erp01;
  - luật 100300;
  - `vps-deploy.sh` thêm bước kiểm tra giờ +07, kiểm tra iptables, kiểm tra `ossec.vps.conf` khớp `ossec.conf`;
  - `scripts/demo_tan_cong.sh`.

**Tự kiểm tra:**
- Dựng lại toàn bộ trên một máy mới thì làm những bước gì, theo thứ tự nào?
- Muốn xem dashboard trên VPS từ laptop thì gõ lệnh gì? (SSH tunnel tới cổng 443.)

---

## Tầng 7. Xác thực và phân quyền (2.3.1, 2.9, 3.3, 3.9.1, Kết luận)

Chủ đề này có **hai nghĩa**, và hội đồng có thể hỏi cả hai:
- **(a) Xác thực, phân quyền *của* hệ thống:** ai được vào SIEM, được làm gì. Đây là phần bảo vệ chính hệ thống giám sát.
- **(b) Xác thực, phân quyền *được* hệ thống giám sát:** đăng nhập và cấp quyền của người dùng trong doanh nghiệp.

**Đọc gì:**
- Báo cáo mục 2.3.1, 2.9, 3.3, 3.9.1 (Bảng 3.5).
- Phần Kết luận: dòng hạn chế "Correlator tắt xác minh chứng chỉ, dùng tài khoản quản trị" và kiến nghị 1–3.
- `docker/single-node/docker-compose.yml`: các biến `*_USERNAME`, `*_PASSWORD`, `*_SSL_*`.
- `docker/single-node/.env`: chỉ xem **tên** biến, đừng chép mật khẩu ra đâu.
- `config/wazuh_indexer/internal_users.yml`, `config/wazuh_indexer/wazuh.indexer.yml` (`authcz.admin_dn`).
- `config/wazuh_dashboard/wazuh.yml`, `config/wazuh_dashboard/opensearch_dashboards.yml`.
- `config/wazuh_manager/ossec.conf` (khối `<auth>`), `config/wazuh_manager/api.yaml`.
- `generate-certs.yml`, `config/certs.yml`.
- `docs/runbook-deploy.md`: giai đoạn D và bước E2.

**(b) Hệ thống giám sát xác thực và phân quyền thế nào:**
- [ ] **Xác thực, trên log ERP:**
  - 100110 / 100111: đăng nhập thành công / thất bại;
  - 100120: dò mật khẩu;
  - 100121: rải mật khẩu;
  - 100122 / 100123: đăng nhập ngoài giờ.
- [ ] **Xác thực, trên SSH:** luật có sẵn của Wazuh (5710, 5715, 5760, 40112), tự gắn T1110.001 và T1021.004.
- [ ] **Luật tương quan cho xác thực:** `brute_force_then_success`, `impossible_travel`, `account_takeover_to_exfil`.
- [ ] **Phân quyền:**
  - 100140 / 100141: cấp quyền / cấp quyền admin (T1098);
  - sudo: 5402 / 5403 (T1548.003);
  - chuỗi `privilege_then_config_change`: cấp quyền admin rồi sửa tệp cấu hình.

**(a) Mỗi kênh trong hệ thống xác thực ra sao:**

| Kênh | Xác thực bằng gì | Điểm cần biết |
|---|---|---|
| Agent đăng ký (1515, authd) | Lab: `use_password=no`, ai tới được cổng 1515 cũng đăng ký được. VPS: `use_password=yes`, mật khẩu ở `authd.pass` | `ssl_verify_host=no`, `use_source_ip=no`: chưa xác thực agent bằng chứng chỉ |
| Agent gửi log (1514) | Khoá riêng của từng agent trong `client.keys`, sự kiện được mã hoá bằng khoá đó | Lộ khoá của một agent thì giả được agent đó |
| Syslog (514/udp) | **Không có** | Chỉ lọc theo `allowed-ips`; IP nguồn của gói UDP giả mạo được |
| Filebeat (trong manager) → Indexer | Tài khoản `admin` + TLS, `verification_mode: full` | Kiểm cả CA lẫn tên máy |
| Dashboard → Indexer | Tài khoản `kibanaserver` + TLS, `verificationMode: certificate` | Chỉ kiểm CA, không kiểm tên máy |
| Dashboard → Wazuh API | Tài khoản `wazuh-wui` (`wazuh.yml`), `run_as: false` | API dùng JWT. `api.yaml`: `max_login_attempts: 50`, `block_time: 300` |
| Correlator → Indexer | Tài khoản `admin` | `INDEXER_VERIFY_CERTS=false`, không kiểm chứng chỉ |
| Người vận hành → Dashboard | Tài khoản nội bộ của OpenSearch Security, qua HTTPS | Trên VPS cổng 443 chỉ bind 127.0.0.1, phải qua **SSH tunnel**, nên có thêm lớp xác thực SSH |
| `securityadmin.sh` | **Chứng chỉ** admin (`admin.pem`, khớp `authcz.admin_dn`), không dùng mật khẩu | Phải chạy để khởi tạo phân quyền, nếu không mọi request trả 503 |

- [ ] Thuộc bảng trên: mỗi kênh dùng gì để xác thực, kênh nào **không** xác thực (syslog), kênh nào tắt kiểm chứng chỉ (correlator).
- [ ] **TLS:**
  - chứng chỉ sinh bằng `generate-certs.yml` cho 3 node, chung một `root-ca`;
  - thư mục `config/certs/` bị loại khỏi git;
  - transport giữa các node Indexer tắt kiểm tên máy (`enforce_hostname_verification: false`).
- [ ] **Phân quyền ở Indexer (OpenSearch Security):**
  - người dùng khai báo trong `internal_users.yml`; `admin` và `kibanaserver` là tài khoản mẫu ("Demo");
  - `admin` có vai trò `all_access`, tức toàn quyền;
  - correlator và Filebeat đều đang dùng `admin`.
- [ ] **Phân quyền ở Wazuh API (RBAC):** `wazuh-wui` mang vai trò `administrator`. Vai trò này quản lý và xoá agent, sửa rule/decoder, khởi động lại manager, gửi lệnh active response, nạp sự kiện.
- [ ] **Chưa tách tài khoản theo người hoặc theo vai trò, chưa có MFA.** Đây là đánh đổi của thiết kế "một người vận hành", nhưng phải tự nói ra được.
- [ ] **Quyền tối thiểu mà correlator thực sự cần:** đọc `wazuh-alerts-*`, ghi và tạo `siem-correlated-*`. Báo cáo đã nêu điểm này trong phần hạn chế và kiến nghị.

**Thực trạng, kiểm tra trực tiếp và đã sửa ngày 01/12/2026** (chỉ đọc mã HTTP trả về, không in mật khẩu):
- [ ] **Trước khi sửa:**
  - Chỉ `admin` đã đổi mật khẩu. `kibanaserver` và `wazuh-wui` vẫn dùng mật khẩu mặc định và đăng nhập được (200).
  - Container attacker nằm cùng mạng Docker `siem-raw_default` nên gọi thẳng được `wazuh.manager:55000` bằng `wazuh-wui` (vai trò `administrator`) và `wazuh.indexer:9200` bằng `kibanaserver` (đọc được `wazuh-alerts-*`).
  - Kẻ chiếm được một máy trong lab vì vậy có thể xoá agent, sửa luật, khởi động lại manager. Bind 127.0.0.1 chỉ chặn được truy cập từ Internet.
- [ ] **Đã sửa ngày 01/12:**
  - Đổi mật khẩu `wazuh-wui` qua API, cập nhật `.env` và `wazuh.yml` của dashboard, tạo lại container manager và dashboard.
  - Đổi hash `kibanaserver` trong `internal_users.yml`, nạp lại bằng `securityadmin.sh -t internalusers`.
  - Kiểm tra lại: mật khẩu mặc định của cả ba tài khoản trả 401, từ host lẫn từ attacker. Dashboard vẫn gọi được API (`check-stored-api` trả 200). 4 agent Active, correlator chạy bình thường.
- [ ] **Biết vì sao phải tạo lại manager:** mỗi lần khởi động, manager chạy `create_user.py` đặt mật khẩu `wazuh-wui` theo `API_PASSWORD` trong biến môi trường. Nếu `.env` còn mật khẩu cũ thì lần khởi động sau sẽ trả mật khẩu về giá trị cũ.
- [ ] **Biết dashboard đọc mật khẩu API ở đâu:** trong `config/wazuh_dashboard/wazuh.yml`, không đọc từ `.env`.
- [ ] **Bí mật trong git:**
  - `.env`, `internal_users.yml` và nay cả `wazuh.yml` được đánh dấu `skip-worktree` (bước B2 của `vps-deploy.sh`). Vì vậy thay đổi trên máy không bị `git add` đưa vào commit; trong git chỉ có giá trị mặc định.
  - Ba tệp chứa mật khẩu (`.env`, `wazuh.yml`, `authd.pass`) đã đặt quyền 600.
- [ ] **Quy trình đã cập nhật:**
  - Runbook giai đoạn D: D5 (`kibanaserver`) và D6 (`wazuh-wui`) thành bắt buộc, thêm D7 (`chmod 600`).
  - `vps-deploy.sh` giai đoạn D kiểm tra cả ba tài khoản đều từ chối mật khẩu mặc định.
- [ ] **Còn lại, chưa làm:**
  - correlator và Filebeat vẫn dùng `admin` (`all_access`);
  - correlator vẫn tắt kiểm chứng chỉ;
  - chưa tách tài khoản theo người, chưa có MFA.

**Tự kiểm tra:**
- Một agent mới muốn gửi log vào manager phải qua những bước xác thực nào, trong lab và trên VPS?
- Correlator đang dùng tài khoản có quyền gì? Nó cần tối thiểu quyền gì?
- Nếu một máy trong mạng bị chiếm, kẻ tấn công có thể dùng gì để làm mù SIEM, và cần sửa gì để chặn đường đó?
- Syslog không có xác thực, vì sao vẫn dùng, và giảm rủi ro bằng cách nào?
- "Nhiều người vận hành thì phân quyền thế nào?" Gợi ý: tách tài khoản theo người, vai trò chỉ đọc cho người xem dashboard, RBAC của Wazuh API.

---

## Tầng 8. Kiểm thử và đánh giá (Chương 4), phần hội đồng hỏi nhiều nhất

**Đọc gì:**
- Báo cáo Chương 4.
- `scripts/eval_detection.py`, `scripts/simulate_attack.py`, `scripts/replay_fp.py`.
- Các tệp trong `data/results/`, cột "Bằng chứng" ở tầng 10.
- `docs/giao-trinh-hieu-he-thong.md`, Chương 4.

**Phương pháp — phải hiểu:**
- [ ] **TP / FN / FP / TN** trong ngữ cảnh SIEM. **Không dùng accuracy** vì TN đếm không có nghĩa: mỗi dòng log lành tính là một TN, nên accuracy luôn gần 100%.
- [ ] **Các chỉ số:**
  - Recall = TP/(TP+FN);
  - Precision = TP/(TP+FP);
  - F1;
  - **FP/ngày**: chỉ số quan trọng nhất với SMB;
  - **MTTD**: tính từ sự kiện cuối tới dòng log "N finding" của correlator.
- [ ] **8 kịch bản (Bảng 4.1)** và alert kỳ vọng của mỗi kịch bản. `all` gồm 71 sự kiện.
  - `--delay` phải ≤ 1 giây.
  - Recall chỉ tính 5 kịch bản có luật tương quan kỳ vọng: exfil, full, impossible-travel, insider, scan-then-login. Thêm `priv-config` từ lần 4.
- [ ] **Hai cách đưa sự kiện vào:**
  - syslog thẳng vào manager: alert mang agent `wazuh.manager`;
  - `--via-agent erp01`: ghi vào `app.log` của erp01 nên giống log thật. Có từ 22/11.
- [ ] **Tấn công SSH thật** từ attacker vào fs01 (`full-attack.sh`, `privesc.sh`):
  - lớp 1–2 sinh 135 alert từ luật có sẵn;
  - lớp 3 sinh `brute_force_then_success [172.19.0.9]` và `privilege_then_config_change [fs01]`;
  - lần đầu hỏng vì `known_hosts` còn khoá cũ của fs01.

**Kết quả — phải nhớ và giải thích được:**
- [ ] **5 lần đo Recall:**

  | Lần | Ngày | Kết quả | Ghi chú |
  |---|---|---|---|
  | 1 | Chủ nhật 18/10 | 3/6 | trượt `full` và `impossible-travel` |
  | 2 | thứ Tư 18/11 | 6/6 | |
  | 3 | thứ Sáu 20/11, ngoài giờ, sau khi sửa luật | 6/6 | |
  | 4 | Chủ nhật 22/11, qua erp01 | 7/7 | |
  | 5 | thứ Năm 26/11, demo tự động | 7/7 | |

- [ ] **Vì sao lần 1 chỉ đạt 3/6:** chạy Chủ nhật nên đăng nhập thành công mang 100123, trong khi 3 luật chỉ nhận 100110. Bộ luật **không đổi** giữa lần 1 và lần 2. Chênh lệch là do *thời điểm chạy*, không phải hệ thống "tốt lên".
- [ ] **`noisy_agent_high_severity` kích hoạt ngoài kỳ vọng** do cách test: mọi sự kiện đều mang cùng agent, cộng dồn exfil 6 + full 8 + insider 6 = 20 alert, đúng ngưỡng.
- [ ] **`privilege_then_config_change` lần đầu kích hoạt ở lần 4.** Trước đó không thể vì hai lý do:
  - sự kiện cấp quyền đi qua syslog nên mang agent `wazuh.manager`, không cùng `agent.name` với sự kiện FIM;
  - erp01 chưa bật FIM realtime.
- [ ] **MTTD 52 – 54 giây**, mới đo **một lần** nên chưa tính được phân bố.
- [ ] **Unit test:** 8/8, sau đó 9/9.
  - `test_rules.sh`: 14 dòng log, 12 dòng ra đúng luật kỳ vọng. Hai ca `NOTOK` và `FAILED_OK` ra 100103, đúng thiết kế, nhưng comment trong script ghi sai kỳ vọng.
  - `negative_rule_test.sh`: 18/18. Lần chạy tối Chủ nhật được 17/18 vì chính bài test phụ thuộc giờ; đã sửa test.
- [ ] **FP, bốn lần đo**, lần nào cũng 0:
  - (1) 734,36 giờ, khoảng 30,6 ngày (18/10 – 18/11);
  - (2) phát lại bộ luật đã sửa bằng `replay_fp.py` trên cùng cửa sổ. Script được đối chiếu trước: trên 4 giờ có tấn công cho đúng 10 finding như correlator thật;
  - (3) 77 giờ trên log nền đúng giờ (23 – 26/11);
  - (4) 101,5 giờ (26 – 30/11), gồm cả cuối tuần nhưng **cuối tuần không có log nền**.
- [ ] **Tài nguyên:**
  - RAM 2,6 – 3,1 GB trên 7,9 GB;
  - heap cao nhất 79%;
  - đĩa từ 44% lên 55%;
  - 0 lần khởi động lại;
  - **398 KB/ngày** với 3 endpoint;
  - ngoại suy 90 ngày: khoảng 35 MB (3 endpoint), khoảng 0,6 GB (50 endpoint). Đây là **ngoại suy**, không phải số đo.
- [ ] **So sánh trước và sau lớp 3 (Bảng 4.4):** 44 alert lớp 1–2 (22 alert mức ≥ 10) thành **7** alert lớp 3. Bốn giá trị:
  - bớt số dòng phải đọc;
  - có thứ tự và ngữ cảnh;
  - bắt được hành vi luật đơn bỏ sót (impossible-travel);
  - nối nhiều nguồn log (firewall với ERP).
- [ ] **Bốn tình huống phản biện (Bảng 4.6):**
  - **A. Bão đăng nhập lành tính:** 400 sự kiện, lớp 3 sinh 0.
  - **B1. Né ngưỡng:** lớp 2 bị né hết, nhưng **`account_takeover_to_exfil` vẫn bắt được** vì ghép theo tài khoản và chỉ cần 3 lần thất bại trong 1 giờ. Đây là bằng chứng mạnh nhất cho giá trị của lớp 3.
  - **B2. Vượt ngưỡng:** cả hai lớp đều bắt được.
  - **C. Nội gián chậm 60 ngày:** **không bắt được** vì cửa sổ dài nhất chỉ 2 giờ. Ngưỡng tuyệt đối cũng không giải quyết được: `ketoantruong` chỉ đứng thứ 4. Hướng đúng là baseline theo từng người dùng.
- [ ] **Giới hạn của phương pháp (4.9):**
  - kiểm chứng vòng tròn;
  - chỉ 3 endpoint;
  - Recall phụ thuộc giờ chạy;
  - MTTD mới đo một lần;
  - nhánh Windows chưa kiểm chứng.

**Tự kiểm tra:**
- "FP = 0 có phải hệ thống hoàn hảo không?" Trả lời có điều kiện: log nền tự sinh, 3 máy, cuối tuần không có hoạt động.
- "Recall 100% trên kịch bản tự viết thì chứng minh được gì?"
- Vì sao `replay_fp.py` đáng tin? (Vì đã được đối chiếu trước với 10 finding thật.)

---

## Tầng 9. Kết luận, hạn chế, kiến nghị

**Đọc gì:** báo cáo phần Kết luận và kiến nghị.

- [ ] **Đóng góp riêng:**
  - hai lớp tự viết;
  - tri thức về Wazuh có được qua thử–sai: `prematch`, luật gốc không để level 0, so khớp không neo là so khớp chuỗi con, `os_regex` không hiểu `[1-9]`, `<time>` theo UTC, luật anh em xét theo level giảm dần.
- [ ] **12 dòng hạn chế.**
  - Hai dòng đầu là **đánh đổi có chủ đích**: không HA, tương quan theo chu kỳ.
  - Ba dòng cuối **đã sửa**: bộ lọc 100110, active response, tzdata.
- [ ] **Hướng phát triển:** nhiều node, luật baseline, threat intelligence và SOAR, log Windows và cloud, đưa test vào CI.
- [ ] **8 việc bắt buộc trước khi áp dụng thật.** Nhớ ít nhất: đổi mật khẩu và chứng chỉ, thu hẹp `allowed-ips`, quyền tối thiểu cho correlator, bật email, quan sát 2 tuần, ISM, đo Recall cả ngoài giờ, đưa active response lên firewall biên.

---

## Tầng 10. Các con số phải thuộc

| Con số | Ý nghĩa | Bằng chứng |
|---|---|---|
| Wazuh 4.9.2, 4 container, 3 endpoint + attacker | quy mô hệ thống | Bảng 2.1 |
| 1514 / 1515 / 514 / 9200 / 443 / 55500 | các cổng | Bảng 2.1, 3.5 |
| 25 luật tự viết, 1 + 4 decoder, 7 luật tương quan, 3 kiểu luật | quy mô phần tự viết | `local_rules.xml`, `smb_attack_chain.yml` |
| 671 dòng Python / 7 tệp | quy mô engine | Bảng 2.7 |
| 60 giây | chu kỳ quét của correlator | `POLL_INTERVAL` |
| 15 phút – 2 giờ | cửa sổ luật tương quan | Bảng 2.8 |
| 6 lần / 120 giây; 8 lần / 300 giây; 15 lần / 60 giây; 10.000 dòng | ngưỡng 100120, 100121, 100220, 100131 | `local_rules.xml` |
| 600 giây | thời gian chặn IP | `ossec.conf`, `active-response-2026-11-22.txt` |
| 734,36 giờ ≈ 30,6 ngày | cửa sổ đo FP đầu tiên | `fp-window.txt` |
| 77 giờ; 101,5 giờ | hai lần đo FP sau khi sửa | `fp-window-2.txt`, `fp-window-3.txt` |
| FP = 0 | ở cả bốn lần đo | như trên + `fp-replay-2026-11-22.txt` |
| 3/6 → 6/6 → 6/6 → 7/7 → 7/7 | 5 lần đo Recall | `recall-*.txt`, `demo-2026-11-26.txt` |
| 52 – 54 giây | MTTD (một lần đo) | mục 4.3 |
| 8/8 → 9/9; 18/18; 12/14 | unit test, test âm tính, test_rules | `unit-test-*`, `negative-rule-test-*`, `test-rules-*` |
| 44 → 7 (22 alert mức ≥ 10) | giá trị của lớp 3 | Bảng 4.4 |
| 147 alert/ngày (ngày làm việc khoảng 207, cuối tuần khoảng 12) | tải lớp 1–2 trong 30,6 ngày | mục 4.7 |
| 178 / 192 / 225 | alert/ngày sau khi sửa giờ (23 – 25/11) | `baseline-2.txt` |
| 398 KB/ngày; 35 MB / 90 ngày (ngoại suy) | dung lượng | mục 4.6 |
| RAM khoảng 2,7 GB / 7,9 GB; heap tối đa 79%; đĩa 44% → 55% | tài nguyên | `health-summary.txt` |
| 30,8 ngày, 0 lần khởi động lại, sẵn sàng 100% | độ ổn định (đợt theo dõi sức khoẻ) | `health.log` |
| 135 alert | tấn công SSH thật vào fs01 | `demo-2026-11-26.txt` |

Chú ý: **30,6 ngày** là cửa sổ đo FP, còn **30,8 ngày** là khoảng theo dõi sức khoẻ. Hai số đều đúng nhưng đo hai thứ khác nhau.

---

## Tầng 11. Điểm dễ bị hỏi vặn

Đây là những chỗ trong báo cáo còn vênh hoặc yếu. Nên biết trước để tự nói ra, hoặc sửa nếu kịp:

1. **Bảng 4.2** mới có 4 cột Recall; lần 5 (26/11) chỉ có trong phần chữ.
2. **"1.480/1.479 điểm đo"** ở mục 4.6: số điểm đo được nhiều hơn số kỳ vọng 1 điểm, báo cáo chưa giải thích. [Suy đoán] Có thể là một lần cron chạy thêm hoặc cách làm tròn mốc đầu và cuối. Cần mở `health.log` kiểm tra trước khi trả lời.
3. **Syslog 514 trên VPS chỉ bind 127.0.0.1**, trong khi thiết kế (2.3.2) nói nhận syslog từ LAN.
   - Trả lời: trên VPS không có thiết bị LAN thật; firewall mô phỏng gửi từ chính máy đó.
   - Khi triển khai thật thì bind ra IP LAN và thu hẹp `allowed-ips`.
4. **Bảng 2.4** xếp dải 100900 trước dải 100300.
5. **Mục 2.6.4 và 2.7 vẫn ghi "đến ngày 20/11/2026"**: đúng tại thời điểm viết. Tầng xác minh thứ tự và ISM đến nay vẫn chưa làm.
6. **Comment trong `test_rules.sh`** ghi kỳ vọng 100101 cho `NOTOK` / `FAILED_OK`, trong khi kết quả đúng thiết kế là 100103.
7. **Điều kiện sequence lỏng** (2.6.4): đã tự nhận, chưa sửa. Hội đồng giỏi sẽ hỏi. Phải giải thích được ví dụ 09:05 → 09:50.
8. **Kiểm chứng vòng tròn**: luôn tự nói trước "Recall đo độ thông suốt của chuỗi xử lý, không đo năng lực bắt tấn công thật".
9. **"Đã khảo sát doanh nghiệp chưa?"**: chưa; dùng mô hình doanh nghiệp mẫu để lặp lại được phép thử.
10. **"Active response có chặn thật không?"**: có, nhưng chỉ trong network namespace của container. Agent khởi động lại thì mất lệnh chặn. Khi áp dụng thật phải đẩy lên firewall biên.
11. **"Vì sao không dùng Sigma, hay rule có sẵn của OpenSearch?"**: báo cáo không bàn tới. [Suy đoán] Nên chuẩn bị một câu trả lời ngắn: YAML tự định nghĩa vừa đủ cho 3 kiểu luật, ít phụ thuộc, giải thích được từng dòng (theo mục 2.1).
12. **Mật khẩu mặc định của `kibanaserver` và `wazuh-wui`**: đến ngày 01/12/2026 hai tài khoản này vẫn dùng mật khẩu mặc định và attacker gọi được API quản trị qua mạng Docker. Đã đổi cùng ngày, mục 2.9 báo cáo đã ghi lại. Phải kể được: phát hiện thế nào, vì sao bind 127.0.0.1 không đủ, sửa ra sao.
13. **Correlator và Filebeat dùng chung `admin` (`all_access`)**; correlator còn tắt kiểm chứng chỉ. Câu hỏi hay gặp: "quyền tối thiểu là gì?"

`docs/bao-ve-hoi-dong.md` (992 dòng), `docs/kich-ban-hoi-dong.md` và `docs/giao-trinh-hieu-he-thong.md` có sẵn bộ câu hỏi, kịch bản demo và giải thích chi tiết. Cả ba tệp viết ngày 18/10, trước nhiều thay đổi về sau, nên một số chỗ đã **cũ**:
- `bao-ve-hoi-dong.md` dòng 259 ghi active response "đã có", nhưng chỉ dựa vào `ossec.conf`. Thực tế đến 22/11 mới chặn được IP.
- `giao-trinh` mục 0.4 ghi nhánh agent "lab chưa dùng". Từ 22/11 đã có `--via-agent erp01`.
- `kich-ban-hoi-dong.md` tính Recall trên 5 kịch bản. Từ lần 4 có thêm `priv-config`.

Khi đọc, lấy báo cáo làm chuẩn.

---

## Tầng 12. Tự tay chạy để hiểu thật

Đọc không bằng làm. Mỗi lệnh dưới đây chạy trên VPS với quyền root, trong thư mục `SIEM-raw`.

1. **Xem các container:**
   ```bash
   docker ps --format '{{.Names}}\t{{.Status}}'
   ```
2. **Xem 4 agent:**
   ```bash
   docker exec siem-raw-wazuh.manager-1 /var/ossec/bin/agent_control -l
   ```
3. **Đưa một dòng log qua decoder và rule.** Xem ba giai đoạn hiện ra như mục 1.5.2. Thử đổi `FAILED` thành `OK` hoặc `NOTOK`, đổi định dạng dòng log, rồi xem ra luật nào.
   ```bash
   printf 'Nov 20 10:00:00 erp01 erpapp: AUTH result=FAILED user=nvhung srcip=192.168.10.24 reason=bad_password path=/api/login\n' | docker exec -i siem-raw-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
   ```
4. **Chạy kiểm thử luật:**
   ```bash
   bash scripts/test_rules.sh
   ```
   ```bash
   bash scripts/negative_rule_test.sh
   ```
5. **Xem correlator đang quét.** Tìm các dòng "Vong quet xong".
   ```bash
   docker logs --tail 30 siem-raw-correlator-1
   ```
6. **Chạy một kịch bản rồi xem lớp 3 bắt được gì:**
   - Đợi khoảng 75 giây sau khi chạy, rồi xem log correlator và dashboard "SIEM-raw - Alert tương quan".
   - Lệnh này sinh alert thật vào Indexer. Đừng chạy trong lúc đang đo FP.
   ```bash
   python3 scripts/simulate_attack.py --scenario full
   ```
7. **Unit test của engine:**
   ```bash
   python3 correlation/tests/test_engine.py
   ```
8. **Đọc kết quả gốc:** mở `data/results/demo-2026-11-26.txt` và `data/results/fp-window-3.txt`. Đối chiếu với số trong báo cáo.

---

## Từ điển nhanh

| Từ | Nghĩa ngắn |
|---|---|
| agent | chương trình nhỏ trên từng máy, gửi log về manager |
| decoder | bộ tách dòng log thành các trường có tên |
| rule / luật | điều kiện trên các trường; khớp thì sinh alert có ID và level |
| alert | bản ghi "có chuyện" do rule sinh ra, lưu trong Indexer |
| finding | kết quả một luật tương quan tìm được; được ghi thành alert lớp 3 |
| index | "bảng" dữ liệu trong OpenSearch, chia theo ngày |
| aggregation / bucket | phép gom nhóm và đếm trên Indexer / một nhóm kết quả |
| FIM / syscheck | giám sát thay đổi tệp |
| SCA | đánh giá cấu hình an toàn theo bộ tiêu chí |
| rootcheck | dò dấu hiệu rootkit, trojan |
| active response | Wazuh tự chạy lệnh (ở đây là chặn IP) khi luật được kích hoạt |
| white_list | các IP không bao giờ bị active response chặn |
| ISM | chính sách tự xoá index cũ của OpenSearch |
| HA | chịu lỗi nhiều node |
| SSH tunnel | đường hầm qua SSH để mở dashboard trên VPS mà không phơi cổng ra ngoài |
| log nền | hoạt động lành tính do app-logger sinh ra, dùng để đo cảnh báo giả |
| TP / FN / FP | bắt đúng / bỏ sót / báo nhầm |
| Recall / MTTD | tỉ lệ bắt được / thời gian từ sự kiện tới lúc phát hiện |
| tất định | cùng đầu vào thì luôn ra cùng kết quả (ở đây là `_id`) |

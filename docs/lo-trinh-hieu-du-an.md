# Lộ trình đọc hiểu dự án SIEM-raw

Tài liệu này đi cùng trang checklist trên claude.ai và có cùng nội dung. Mỗi tầng mở đầu bằng một đoạn nói tầng đó dạy gì. Mỗi mục có một dòng tóm tắt (ô để tích) và phần **Giải thích** ngay bên dưới.

Cách dùng:

- Đọc từ tầng 0. Tầng sau dựa vào tầng trước.

- Đọc dòng tóm tắt; chưa hiểu thì đọc phần giải thích.

- Chỉ tích khi đã tự nói lại được mà không nhìn tài liệu.

- Câu "Tự kiểm tra": tự trả lời trước, rồi mới đọc trả lời mẫu.

- Tầng "Các con số phải thuộc" và "Điểm dễ bị hỏi vặn" nên đọc lại nhiều lần trước buổi bảo vệ.

---


## Tầng 0. Cả dự án trong 5 câu

*Nói trôi chảy được 5 câu này rồi mới đi tiếp.*

Tầng này gói cả đồ án vào năm câu: bài toán, việc đã làm, ba lớp phát hiện, kết quả đã chứng minh và giới hạn. Năm câu này là cái khung. Mọi chi tiết ở các tầng sau đều treo vào một trong năm ý đó.

Khi hội đồng hỏi, phần lớn câu hỏi rơi vào một trong năm ý này. Nếu bạn nắm chắc khung, bạn luôn có chỗ để quay về khi bị hỏi dồn hoặc bị hỏi chéo sang phần khác.

Đọc xong tầng này, bạn phải tự nói được, không nhìn giấy: đồ án giải quyết vấn đề gì cho ai, dùng nền tảng gì, phần nào do đồ án tự viết, con số nào chứng minh kết quả, và con số đó chưa chứng minh được điều gì. Bạn nên tập nói to từng câu, mỗi câu dưới 30 giây.

### Năm câu phải nói được

- [ ] **Bài toán:** doanh nghiệp vừa và nhỏ không có đội an ninh, không đủ tiền mua SIEM thương mại, chỉ có một người IT kiêm nhiệm. Log nằm rải rác trên từng máy nên bị tấn công mà không ai biết.

  **Giải thích:**
  > Đây là câu trả lời cho "vì sao làm đề tài này". **SMB** là doanh nghiệp vừa và nhỏ. **Log** là nhật ký mà máy tính và phần mềm tự ghi lại, ví dụ "user nvhung đăng nhập thất bại lúc 13:40". **SIEM** là hệ thống gom log từ nhiều máy về một chỗ, rồi tự tìm dấu hiệu tấn công trong đó. **SOC** là đội chuyên trực và xử lý sự cố an ninh.
  >
  > Theo phần Mở đầu của báo cáo, SMB gặp các rủi ro cụ thể: tài khoản bị dò mật khẩu rồi bị chiếm, nhân viên mang dữ liệu khách hàng đi trước khi nghỉ việc, quyền quản trị bị cấp sai, thiết bị mạng bị dò quét từ Internet. Người phụ trách CNTT kiêm nhiệm, mỗi ngày chỉ có vài phút xem cảnh báo. Log vẫn được sinh ra nhưng nằm rải rác trên từng máy, nên sự cố thường chỉ lộ ra khi hậu quả đã xảy ra.
  >
  > Bạn cần nhớ câu này vì mọi quyết định thiết kế sau đó đều suy ra từ nó: chỉ dùng mã nguồn mở, dựng bằng một lệnh, coi số cảnh báo giả mỗi ngày là chỉ số quan trọng nhất.

- [ ] **Đã làm:** dựng SIEM trên Wazuh 4.9.2 chạy Docker một máy, tự viết thêm decoder và luật cho log ERP nội bộ, và một engine tương quan bằng Python để ghép nhiều sự kiện thành chuỗi tấn công.

  **Giải thích:**
  > Câu này trả lời "em đã làm gì". Bạn phải tách rõ phần có sẵn và phần tự viết.
  >
  > Phần có sẵn là **Wazuh 4.9.2**, một nền tảng giám sát an ninh mã nguồn mở. Wazuh chạy bằng **Docker**, công cụ đóng gói mỗi phần mềm vào một "hộp" riêng gọi là container. **Một node** nghĩa là mọi thành phần chạy trên cùng một máy chủ, dựng bằng Docker Compose (tệp `docker/single-node/docker-compose.yml`).
  >
  > Phần tự viết gồm ba thứ:
  > - **Decoder**: bộ tách một dòng log thô thành các trường có tên như `dstuser`, `srcip`. Nằm ở `custom/decoders/local_decoder.xml`, dành cho log ERP (phần mềm quản lý bán hàng, kho của doanh nghiệp).
  > - **Luật** (rule): điều kiện mà khi log khớp thì sinh cảnh báo. Nằm ở `custom/rules/local_rules.xml`, dải ID 100100–100220.
  > - **Engine tương quan**: chương trình Python trong `correlation/`, cứ 60 giây đọc lại các cảnh báo và ghép chúng thành chuỗi tấn công theo 7 luật YAML trong `correlation/rules/smb_attack_chain.yml`.
  >
  > Ngoài ra còn dashboard, sổ tay vận hành tiếng Việt, kịch bản tấn công giả lập và việc chạy liên tục trên VPS. Hội đồng thường hỏi "phần nào là của em". Bạn trả lời bằng ba thứ ở danh sách trên.

- [ ] **Ba lớp phát hiện:** lớp 1 là luật có sẵn của Wazuh, lớp 2 là luật tự viết, lớp 3 là engine tương quan đọc lại alert của lớp 1–2 và ghép thành chuỗi.

  **Giải thích:**
  > Hệ thống phát hiện theo ba lớp chồng lên nhau. Lớp trên bù cho chỗ thiếu của lớp dưới.
  >
  > - **Lớp 1**: bộ luật có sẵn của Wazuh. Nó nhận ra tấn công đã biết trên hệ điều hành và dịch vụ phổ biến, ví dụ dò mật khẩu SSH. Nó không hiểu log riêng của ứng dụng ERP.
  > - **Lớp 2**: decoder và luật tự viết trong `custom/`. Ví dụ 100120 (dò mật khẩu), 100121 (rải mật khẩu), 100131 (xuất dữ liệu hàng loạt), 100141 (cấp quyền admin), 100220 (quét cổng). Mỗi luật chỉ nhìn một nguồn log, trong cửa sổ vài giây đến vài phút.
  > - **Lớp 3**: engine tương quan trong `correlation/`. Nó đọc **alert** (cảnh báo đã được ghi) của lớp 1 và 2 từ Indexer, cửa sổ 15 phút đến 2 giờ, rồi ghi kết quả vào index `siem-correlated-*`.
  >
  > Báo cáo so sánh: lớp 1 là cảm biến có sẵn của nhà sản xuất, lớp 2 là cảm biến lắp thêm cho đúng thiết bị, lớp 3 là người bảo vệ ghép các sự kiện rời rạc thành một câu chuyện. Ví dụ luật `account_takeover_to_exfil`: ít nhất 3 lần đăng nhập sai (100111), rồi đăng nhập được (100110), rồi xuất dữ liệu (100130/100131), cùng một tài khoản, trong 1 giờ.
  >
  > Điểm dễ nhầm: lớp 3 không đọc log thô. Sự kiện nào không thành alert ở lớp 1–2 thì lớp 3 không thấy.

- [ ] **Đã chứng minh:** chạy liên tục trên VPS từ 18/10/2026; lớp 3 không có cảnh báo giả (FP = 0); Recall 6/6 rồi 7/7 trên kịch bản tự viết; 44 alert rời rạc gộp thành 7 alert có ngữ cảnh; tự chặn IP kẻ tấn công trong 600 giây.

  **Giải thích:**
  > Câu này là phần "kết quả". Bạn cần hiểu hai thuật ngữ trước. **FP** (False Positive, cảnh báo giả) là lần hệ thống báo động khi không có tấn công. **Recall** là tỉ lệ số tấn công bắt được trên tổng số tấn công đã chạy thử.
  >
  > Các con số thật trong báo cáo:
  > - **FP = 0**: hệ thống chạy trên VPS từ 18/10/2026 20:40:10 đến 18/11/2026 11:01:59, tức 734,36 giờ (khoảng 30,6 ngày). Lớp 3 sinh 0 alert. Đo thêm 77 giờ trên log nền đúng giờ (23–26/11) và 101,5 giờ có cả cuối tuần (26–30/11): vẫn 0.
  > - **Recall**: lần 1 (Chủ nhật 18/10) chỉ đạt 3/6. Lần 2 (18/11, giờ hành chính) đạt 6/6. Sau khi sửa bộ lọc ngày 20/11, đo ngoài giờ đạt 6/6. Đo qua agent erp01 ngày 22/11, thêm kịch bản leo quyền, đạt 7/7. Con số 6 đến từ 5 kịch bản, trong đó kịch bản full kỳ vọng 2 luật.
  > - **44 thành 7**: trên cùng luồng sự kiện, 44 alert lớp 1–2 (22 alert mức từ 10 trở lên) được gộp thành 7 alert lớp 3. Mỗi alert có đối tượng, số sự kiện làm bằng chứng và mã MITRE ATT&CK.
  > - **600 giây**: active response (phản ứng tự động) gọi lệnh `firewall-drop` chặn IP khi luật 100120 hoặc 100220 nổ. Đã kiểm chứng ngày 22/11/2026: attacker 172.19.0.9 bị chặn trên erp01 và tự được gỡ sau đúng 600 giây.
  >
  > Hội đồng có thể hỏi vì sao lần 1 chỉ 3/6. Câu trả lời: lần đó chạy Chủ nhật, đăng nhập thành công mang mã 100123 thay vì 100110, nên ba luật tương quan không ghép được chuỗi. Lỗi đã sửa ngày 20/11/2026 (mục 4.3).

- [ ] **Giới hạn:** số liệu đo trên log nền và kịch bản do chính đồ án sinh ra, quy mô 3 máy container. Như vậy mới chứng minh chuỗi xử lý chạy thông suốt, chưa chứng minh bắt được tấn công thật.

  **Giải thích:**
  > Câu này là phần tự nhận giới hạn. Nói trước giới hạn thì hội đồng khó bắt bẻ hơn.
  >
  > **Log nền** là log hoạt động bình thường, không có tấn công. Trong đồ án, log nền do script `app-logger.py` tự sinh trên erp01. **Kịch bản tấn công** cũng do đồ án tự viết. Lab chỉ có 3 endpoint (máy được giám sát) là erp01, fs01, pc01, đều là container Ubuntu. Ứng dụng ERP cũng là mô phỏng.
  >
  > Báo cáo gọi đây là phép kiểm chứng **mang tính vòng tròn** (mục 4.9): đề tự ra, bài tự giải. Vì vậy các con số chứng minh được rằng log đi đúng đường từ máy nguồn, qua decoder, luật, Indexer, tới engine tương quan và ra alert. Chúng chưa chứng minh hệ thống bắt được tấn công thật do người lạ thực hiện, cũng chưa đo FP trên log thật của một doanh nghiệp.
  >
  > Giới hạn khác cần nhớ: không bắt được nội gián lấy dữ liệu chậm trong 60 ngày (vượt cửa sổ 2 giờ của mọi luật); Windows mới dừng ở hướng dẫn cài agent; chưa có chính sách tự xoá dữ liệu cũ. Khi áp dụng thật, báo cáo kiến nghị chạy hai tuần ở chế độ quan sát để hiệu chỉnh ngưỡng.


---

## Tầng 1. Kiến thức nền

*Chương 1, mục 1.1 – 1.7.*

Tầng này là phần lý thuyết của Chương 1, mục 1.1 – 1.7. Nó trả lời năm câu hỏi: SIEM là gì và khác các sản phẩm gần nó ra sao; MITRE ATT&CK là gì và dự án phủ những kỹ thuật nào; Wazuh xử lý một dòng log như thế nào; engine tương quan đếm trên Indexer bằng những phép tổng hợp nào; và đặc thù của doanh nghiệp nhỏ dẫn tới quyết định thiết kế gì.

Bạn cần tầng này vì hai lý do. Hội đồng hay hỏi lý thuyết để xem bạn có hiểu thật không. Và nếu không nắm cách Wazuh đếm và giới hạn của nó, bạn sẽ không giải thích được vì sao phải viết thêm engine Python.

Đọc xong, bạn phải tự làm được: kể năm chức năng SIEM kèm thành phần đảm nhận; đọc một luật trong `local_rules.xml` và nói nó đếm gì; giải thích vì sao luật có thể im lặng mà không báo lỗi; đọc một truy vấn aggregation trong `engine.py`.

**Đọc gì:**

- Báo cáo mục 1.1 – 1.7
- `docs/giao-trinh-hieu-he-thong.md`, Chương 5 (lý thuyết nền)
- Cùng tệp, Chương 1 (decoder) và Chương 2 (rule), phần Nguyên lý

### SIEM là gì

- [ ] SIEM = SIM (lưu trữ, tra cứu, báo cáo dài hạn) + SEM (theo dõi, tương quan, cảnh báo gần thời gian thực).

  **Giải thích:**
  > **SIEM** (Security Information and Event Management) là hợp nhất của hai mảng cũ.
  >
  > - **SIM** (Security Information Management, quản lý thông tin an ninh): lưu log lâu dài, tra cứu lại, làm báo cáo. Giống một kho hồ sơ có mục lục.
  > - **SEM** (Security Event Management, quản lý sự kiện an ninh): theo dõi log gần thời gian thực, ghép các sự kiện lại và phát cảnh báo. Giống camera có người trực.
  >
  > Trong dự án, phần SIM là Wazuh Indexer lưu index `wazuh-alerts-*` và `siem-correlated-*`, cùng Dashboard để tra cứu. Phần SEM là tiến trình `wazuh-analysisd` so khớp luật ngay khi log tới, engine tương quan quét mỗi 60 giây, và active response chặn IP.
  >
  > Câu này hay được dùng để trả lời câu hỏi "SIEM khác một máy chủ gom log ở đâu". Máy chủ gom log chỉ có phần SIM. SIEM có thêm phần SEM là phát hiện và cảnh báo.

- [ ] Gom log về một chỗ mới là điều kiện. Giá trị thật là biến hàng nghìn dòng log thành vài cảnh báo một người đọc kịp.

  **Giải thích:**
  > Gom log về một chỗ là điều kiện cần. Nếu log vẫn nằm rải rác trên từng máy thì không ai đọc được. Nhưng chỉ gom thôi thì người quản trị nhận về một đống log còn lớn hơn.
  >
  > Giá trị thật của SIEM là **lọc và ghép**: biến hàng nghìn dòng log rời rạc thành vài cảnh báo có ý nghĩa, đủ ít để một người đọc kịp trong vài phút mỗi ngày.
  >
  > Số liệu của dự án minh hoạ đúng ý này. Trong 30,6 ngày chỉ có log nền, lớp 1–2 sinh trung bình 147 alert/ngày (ngày làm việc khoảng 207, cuối tuần khoảng 12), không alert nào mức từ 10 trở lên, còn lớp 3 sinh 0 alert. Khi chạy kịch bản tấn công, 44 alert lớp 1–2 được gộp thành 7 alert lớp 3. Vì vậy nhịp vận hành ở mục 2.8 là: hằng ngày chỉ xem alert lớp 3 và alert critical/high, còn lớp 1–2 chỉ tra khi cần điều tra.
  >
  > Nếu hội đồng hỏi "SIEM để làm gì", bạn đừng dừng ở "để gom log".

- [ ] Năm chức năng và thành phần đảm nhận (Bảng 1.1): thu thập (agent TCP 1514, syslog UDP 514), chuẩn hoá (decoder), tương quan (rule có frequency và engine Python), cảnh báo (alert từ level 3, active response), lưu trữ (Indexer).

  **Giải thích:**
  > Báo cáo coi một hệ thống là SIEM khi có đủ năm chức năng. Bảng 1.1 gắn từng chức năng vào thành phần cụ thể:
  >
  > - **Thu thập**: nhận log về. Agent Wazuh gửi qua cổng TCP 1514 trên kênh mã hoá. Thiết bị không cài được agent, như firewall, gửi syslog qua UDP 514. TCP là giao thức có xác nhận đã nhận; UDP gửi đi không chờ xác nhận nên có thể mất gói.
  > - **Chuẩn hoá**: biến dòng log thô thành các trường có tên. Do decoder có sẵn của Wazuh và decoder tự viết `local_decoder.xml` đảm nhận.
  > - **Tương quan**: ghép nhiều sự kiện thành một phát hiện. Ở mức đơn giản là luật Wazuh có `frequency` (ví dụ 100120: 6 lần sai trong 120 giây). Ở mức sâu là engine Python.
  > - **Cảnh báo**: sinh alert có mức độ. Chỉ sự kiện từ level 3 trở lên mới thành alert. Kèm active response `firewall-drop` cho luật 100120 và 100220.
  > - **Lưu trữ**: Wazuh Indexer (dựa trên OpenSearch), index `wazuh-alerts-*` và `siem-correlated-*`.
  >
  > Khi trình bày, bạn nên nói mỗi chức năng kèm tên thành phần. Hội đồng dễ tin hơn khi nghe tên tệp, số cổng, ID luật.

- [ ] Vòng đời log 6 bước: sinh, thu, chuẩn hoá, phân tích, lưu, xoá. Bước xoá chưa làm vì chưa có ISM; đây là một hạn chế.

  **Giải thích:**
  > Mỗi dòng log đi qua sáu bước: **sinh** ra tại nguồn, được **thu** về, được **chuẩn hoá**, được **phân tích**, được **lưu**, và cuối cùng bị **xoá** khi hết hạn.
  >
  > Trong dự án (Bảng 1.2):
  > - Sinh: ứng dụng ERP, firewall, máy trạm, máy chủ.
  > - Thu: khối `<remote>` trong `ossec.conf`, syslog UDP 514 và agent TCP 1514.
  > - Chuẩn hoá: `local_decoder.xml` và decoder có sẵn.
  > - Phân tích: `local_rules.xml` và engine `correlation/`.
  > - Lưu: Indexer, index `wazuh-alerts-*` và `siem-correlated-*`.
  > - Xoá: **chưa làm**.
  >
  > **ISM** (Index State Management) là cơ chế của OpenSearch tự xử lý index theo chính sách, ví dụ xoá index cũ hơn N ngày. Dự án chưa đặt chính sách này, nên dữ liệu chỉ tích luỹ thêm.
  >
  > Vì sao đây là hạn chế thật: VPS từng đầy đĩa 100% ngày 18/10/2026 (do dữ liệu CVE). Hệ thống giám sát mà tự làm đầy đĩa thì hỏng đúng ở điểm đề tài coi là thế mạnh. Mức tăng hiện nhỏ, trung bình 398 KB/ngày với 3 endpoint; ngoại suy 90 ngày khoảng 0,6 GB với 50 endpoint (đây là ngoại suy, không phải số đo). Hướng sửa trong phần Kết luận: thêm ISM policy xoá index cũ.

- [ ] Phân biệt 4 loại sản phẩm (Bảng 1.3): Log management chỉ lưu và tìm; SIEM thêm tương quan, cảnh báo; XDR thiên về endpoint, phản ứng sâu; SOAR điều phối playbook, không tự phát hiện.

  **Giải thích:**
  > Bảng 1.3 phân biệt bốn loại sản phẩm hay bị lẫn với nhau:
  >
  > - **Log management** (quản lý log): thu, lưu, tìm kiếm log. Không có tương quan, không tự phát hiện.
  > - **SIEM**: thêm chuẩn hoá, tương quan và cảnh báo lên trên phần quản lý log.
  > - **XDR** (Extended Detection and Response): kết hợp phát hiện với phản ứng trực tiếp trên **endpoint**, tức máy đầu cuối như máy trạm, máy chủ. Dữ liệu tập trung vào endpoint, phản ứng sâu hơn.
  > - **SOAR** (Security Orchestration, Automation and Response): điều phối quy trình xử lý sự cố bằng **playbook**, tức kịch bản xử lý viết sẵn và chạy tự động từng bước. SOAR không tự phát hiện, nó nhận đầu vào từ SIEM.
  >
  > Mẹo nhớ theo câu hỏi mà mỗi loại trả lời: log management trả lời "đã xảy ra gì"; SIEM trả lời "cái gì đáng lo"; XDR trả lời "trên máy đó đang chạy gì và dừng nó lại"; SOAR trả lời "phát hiện rồi thì làm các bước nào".
  >
  > Bảng này là nền để bạn tự xếp loại dự án ở mục kế tiếp.

- [ ] Dự án là SIEM, không phải XDR. Active response chỉ là phần sơ khai của SOAR.

  **Giải thích:**
  > Theo Bảng 1.3, dự án thuộc nhóm **SIEM**. Nó gom log từ nhiều nguồn, chuẩn hoá, tương quan và cảnh báo.
  >
  > Dự án chưa phải **XDR**. XDR cần dữ liệu sâu trên máy đầu cuối, như tiến trình đang chạy, và phản ứng ngay trên máy đó. Dự án chủ yếu thu log ứng dụng ERP, log firewall và log hệ thống của agent. Nó không có thành phần ghi lại tiến trình (EDR).
  >
  > Dự án có một phần **sơ khai của SOAR** là active response. Khi luật 100120 (dò mật khẩu) hoặc 100220 (quét cổng) nổ, Wazuh gọi lệnh `firewall-drop` chặn IP nguồn trong 600 giây. Đó chỉ là một hành động đơn lẻ, không có playbook nhiều bước. SOAR đầy đủ nằm ngoài phạm vi ngay từ đầu (Mở đầu, mục 3).
  >
  > Cơ chế này đã được kiểm chứng ngày 22/11/2026: erp01 chặn attacker 172.19.0.9, còn đợt quét từ 203.0.113.111 bị chặn trên cả erp01, fs01, pc01; sau 600 giây lệnh chặn tự gỡ. Điểm dễ nhầm: trước 22/11, alert 651 "Host Blocked" vẫn xuất hiện dù IP không bị chặn, vì container thiếu iptables. Alert 651 vì thế không phải bằng chứng đã chặn (mục 2.5.4).


### MITRE ATT&CK

- [ ] Ba cấp: Tactic (mục tiêu), Technique (cách làm, ví dụ T1110), Sub-technique (biến thể, ví dụ T1110.003).

  **Giải thích:**
  > **MITRE ATT&CK** là cơ sở tri thức mở về cách kẻ tấn công hành động trong thực tế, do tổ chức MITRE duy trì. Nó chia thành ba cấp, từ rộng tới hẹp:
  >
  > - **Tactic** (chiến thuật): mục tiêu của kẻ tấn công ở một giai đoạn. Ví dụ Initial Access (vào được hệ thống), Credential Access (lấy thông tin đăng nhập), Exfiltration (mang dữ liệu ra ngoài).
  > - **Technique** (kỹ thuật): cách cụ thể để đạt mục tiêu đó, có mã dạng T và bốn chữ số. Ví dụ **T1110 Brute Force**, dò mật khẩu bằng cách thử nhiều lần.
  > - **Sub-technique** (kỹ thuật con): một biến thể của kỹ thuật, thêm phần đuôi sau dấu chấm. Ví dụ **T1110.003 Password Spraying**, rải một vài mật khẩu phổ biến lên nhiều tài khoản.
  >
  > Bạn có thể nhớ như một cuốn sách: tactic là chương, technique là bài, sub-technique là mục nhỏ trong bài.
  >
  > Trong dự án, luật 100120 gắn T1110. Nó đếm 6 lần sai trên **cùng một tài khoản** từ cùng một IP trong 120 giây. Luật 100121 gắn T1110.003. Nó đếm 8 lần sai trên **nhiều tài khoản khác nhau** từ cùng một IP trong 300 giây. Hội đồng có thể hỏi brute force khác spraying ở đâu; bạn trả lời bằng hai luật này.

- [ ] Gắn luật vào ATT&CK để đo được độ phủ bằng ngôn ngữ chung của ngành.

  **Giải thích:**
  > Gắn luật vào ATT&CK nghĩa là ghi kèm mỗi luật mã kỹ thuật tấn công mà nó phát hiện.
  >
  > Lợi ích là có **ngôn ngữ chung**. Nói "hệ thống có luật 100120" thì chỉ người trong dự án hiểu. Nói "hệ thống phủ T1110 Brute Force" thì người làm an ninh ở đâu cũng hiểu. Nhờ đó độ phủ đo được, so sánh được với hệ thống khác, và chỗ hổng chỉ ra được bằng tên cụ thể.
  >
  > Trong dự án, mã được gắn ở hai nơi. Luật Wazuh dùng thẻ `<mitre><id>...</id></mitre>`. Luật tương quan YAML dùng trường `mitre:`, ví dụ `mitre: [T1110, T1078, T1567]` cho `account_takeover_to_exfil`. Dự án tự gắn tám kỹ thuật (Bảng 1.4).
  >
  > Điểm dễ nhầm: luật con không thừa kế `<mitre>` của luật cha. Trong `local_rules.xml`, luật 100141 (cấp quyền admin) phải ghi lại T1078 dù cha 100140 đã có, rồi thêm T1098. Ngoài tám mã tự gắn, luật có sẵn của Wazuh còn tự gắn thêm mã cho log hệ thống, ví dụ T1110.001, T1021.004 cho SSH và T1548.003 cho sudo (ghi nhận ngày 22/11/2026).

- [ ] Thuộc 8 kỹ thuật dự án tự gắn (Bảng 1.4): T1110, T1110.003, T1046, T1078, T1098, T1543, T1565.001, T1567; biết mỗi mã gắn với luật nào.

  **Giải thích:**
  > Đây là tám kỹ thuật dự án tự gắn (Bảng 1.4). Bạn cần nhớ mã, tên và luật đi kèm:
  >
  > - `T1110` Brute Force (dò mật khẩu): luật 100120, luật tương quan `brute_force_then_success`.
  > - `T1110.003` Password Spraying (rải mật khẩu): luật 100121.
  > - `T1046` Network Service Discovery (dò quét dịch vụ mạng): luật 100220, luật `scan_then_login_attempt`.
  > - `T1078` Valid Accounts (dùng tài khoản hợp lệ): luật 100140, 100141, 100122, 100123, luật `impossible_travel`.
  > - `T1098` Account Manipulation (thao túng tài khoản): luật 100141.
  > - `T1543` Create or Modify System Process (tạo hoặc sửa tiến trình hệ thống): luật `privilege_then_config_change`.
  > - `T1565.001` Stored Data Manipulation (sửa dữ liệu đã lưu): luật 100150, sửa giá đơn hàng.
  > - `T1567` Exfiltration Over Web Service (mang dữ liệu ra qua dịch vụ web): luật 100131, luật `mass_data_export_by_user`.
  >
  > Mẹo nhớ theo bốn nhóm: **đăng nhập** (T1110, T1110.003, T1078), **quyền** (T1098, T1543), **dữ liệu** (T1565.001, T1567), **mạng** (T1046).
  >
  > Điểm dễ nhầm: T1543 chỉ có ở lớp 3, không luật Wazuh tự viết nào mang mã này. Con số "tám" đã tính cả kỹ thuật con.

- [ ] Chưa phủ Execution, Lateral Movement và phần lớn Persistence vì không có EDR (hay Sysmon, auditd) trên endpoint, nên không có log về tiến trình và kết nối giữa các máy.

  **Giải thích:**
  > Ba nhóm tactic này chưa được phủ:
  > - **Execution**: chạy mã độc trên máy.
  > - **Lateral Movement** (di chuyển ngang): từ máy đã chiếm, đi sang máy khác trong mạng nội bộ.
  > - **Persistence** (duy trì): cài cơ chế để quay lại sau khi máy khởi động lại.
  >
  > Muốn thấy những hành vi này, hệ thống cần log về **tiến trình** (chương trình nào chạy, ai chạy) và **kết nối giữa các máy**. Loại log đó thường đến từ **EDR** (phần mềm phát hiện và phản ứng trên máy đầu cuối) hoặc từ công cụ ghi sự kiện hệ điều hành như Sysmon trên Windows, auditd trên Linux.
  >
  > Dự án hiện thu: log ứng dụng ERP, log firewall biên qua syslog, log hệ thống của 3 container Linux (đăng nhập SSH, sudo) và FIM (giám sát thay đổi tệp). Không nguồn nào cho thấy đầy đủ tiến trình hay đường đi từ máy này sang máy khác.
  >
  > Hướng phát triển trong phần Kết luận: thêm nguồn log Windows Security, viết luật `distinct` theo `agent.name` (một tài khoản đăng nhập vào nhiều máy). Điểm dễ nhầm: luật có sẵn của Wazuh có gắn T1021.004 cho log SSH, và kỹ thuật này thuộc nhóm Lateral Movement trong ATT&CK. Đó chỉ là nhãn trên từng sự kiện đăng nhập, chưa phải luật phát hiện chuỗi di chuyển giữa các máy.


### Wazuh bên trong

- [ ] Bốn thành phần: Agent, Manager, Indexer (OpenSearch), Dashboard.

  **Giải thích:**
  > Wazuh gồm bốn thành phần:
  >
  > - **Agent**: chương trình nhỏ chạy trên từng máy được giám sát. Nó đọc log tại chỗ và gửi về manager qua kênh mã hoá.
  > - **Manager**: bộ não. Nhận log, tách trường, so khớp luật, sinh alert.
  > - **Indexer**: kho lưu trữ có mục lục để tìm nhanh. Nó dựa trên **OpenSearch**, một phần mềm mã nguồn mở chuyên lưu và tìm kiếm.
  > - **Dashboard**: giao diện web để tra cứu, xem biểu đồ, quản lý agent.
  >
  > So sánh đời thường: agent là người đưa thư, manager là phòng phân loại thư, Indexer là kho hồ sơ, Dashboard là quầy tra cứu.
  >
  > Trong dự án, agent 4.9.2 được cài trong ba container erp01, fs01, pc01. Manager, Indexer, Dashboard chạy thành container theo `docker/single-node/docker-compose.yml`. Dự án thêm một container thứ năm là **correlator**, chạy engine tương quan. Trên VPS, cổng quản trị (9200 của Indexer, 443 của Dashboard, 55500 của API) chỉ bind vào 127.0.0.1, nên phải vào Dashboard qua SSH tunnel.
  >
  > Điểm dễ nhầm: correlator không thuộc Wazuh. Nó do đồ án tự viết và nói chuyện trực tiếp với Indexer.

- [ ] Trong manager: `wazuh-remoted` nhận log, `wazuh-authd` đăng ký agent, `wazuh-analysisd` chạy decoder và rule, Filebeat đẩy alert sang Indexer.

  **Giải thích:**
  > Bên trong manager có nhiều tiến trình, mỗi tiến trình một việc:
  >
  > - `wazuh-remoted`: nhận log. Nghe cổng 1514/TCP cho agent và 514/UDP cho syslog.
  > - `wazuh-authd`: đăng ký agent mới qua cổng 1515, cấp cho agent khoá để nói chuyện với manager.
  > - `wazuh-analysisd`: chạy decoder rồi so khớp luật, sinh alert. Đây là nơi `local_decoder.xml` và `local_rules.xml` được dùng.
  > - **Filebeat**: công cụ nhỏ đi kèm manager, đọc alert đã sinh và đẩy sang Indexer.
  >
  > Biết tiến trình nào làm gì giúp bạn khoanh vùng lỗi:
  > - Log không về tới manager: xem agent và `wazuh-remoted`.
  > - Log về nhưng không ra alert: xem decoder và luật trong `wazuh-analysisd`, thử bằng `wazuh-logtest`.
  > - Alert có ở manager nhưng không thấy trên Dashboard: xem Filebeat và Indexer.
  >
  > Hội đồng có thể hỏi "log đi từ máy nhân viên tới màn hình như thế nào". Bạn kể lần lượt: agent, `remoted`, `analysisd`, Filebeat, Indexer, Dashboard. Engine tương quan đứng sau Indexer và đọc alert từ đó.

- [ ] Ba giai đoạn xử lý: pre-decoding (tách giờ, tên máy, tên chương trình), decoding (bóc trường), rule matching. Decoder hỏng thì luật im lặng, không báo lỗi; vì vậy mọi luật phải test bằng log mẫu.

  **Giải thích:**
  > `wazuh-analysisd` xử lý mỗi dòng log qua ba giai đoạn nối tiếp:
  >
  > 1. **Pre-decoding** (tiền giải mã): tách phần đầu chuẩn của dòng syslog gồm thời gian, tên máy, tên chương trình. Với dòng `Aug 25 13:40:12 erp01 erpapp: AUTH result=FAILED ...`, nó lấy ra tên máy `erp01` và chương trình `erpapp`.
  > 2. **Decoding** (giải mã): decoder bóc các trường. Decoder cha `erpapp` nhận dòng có `program_name` là `erpapp`. Decoder con `erpapp-auth` nhận phần bắt đầu bằng `AUTH`, dùng regex (biểu thức mẫu) để lấy `status`, `dstuser`, `srcip`...
  > 3. **Rule matching** (so khớp luật): luật xét các trường đó và sinh alert có ID, level.
  >
  > Ba giai đoạn là dây chuyền. Nếu decoder không bóc được trường, luật không có gì để so, nên **không sinh alert và cũng không báo lỗi**. Ví dụ regex lấy `module` bằng `(\w+)`, nên `module=sales-order` có gạch ngang sẽ không khớp.
  >
  > Dự án chống lỗi im lặng bằng hai cách. Thứ nhất, luật 100101 bắt dòng `erpapp` không decode được, và 100102 báo level 7 khi có 5 dòng như vậy trong 300 giây (yêu cầu CN08). Thứ hai, mọi luật được thử bằng log mẫu với `wazuh-logtest`, và `scripts/negative_rule_test.sh` đạt 18/18 ca ngày 22/11/2026.

- [ ] Level 0 – 15. Level 0 làm luật gốc, không sinh alert. `log_alert_level = 3`: từ level 3 trở lên mới thành alert.

  **Giải thích:**
  > Mỗi luật Wazuh có một **level** (mức độ) từ 0 đến 15. Số càng cao, sự kiện càng nghiêm trọng.
  >
  > **Level 0** dùng cho luật gốc: luật để các luật con trỏ tới, tự nó không sinh alert. Ví dụ 100100 "sự kiện ứng dụng erpapp" là gốc của mọi luật ERP. Level 0 còn dùng để dập cảnh báo giả: luật 100300 hạ cảnh báo rootcheck giả của luật 510 về 0.
  >
  > **`log_alert_level`** là ngưỡng trong `ossec.conf`, khối `<alerts>`. Dự án đặt 3. Sự kiện khớp luật level 3 trở lên mới được ghi thành alert và mới sang Indexer.
  >
  > Ví dụ trong `local_rules.xml`:
  > - 100110 đăng nhập thành công: level 3, được ghi.
  > - 100103–100106 (log đã decode, không có gì lạ): level 2, không ghi.
  > - 100120 dò mật khẩu: level 10.
  > - 100141 cấp quyền admin: level 12.
  >
  > Điểm dễ nhầm: luật 100200 (sự kiện firewall) để level 2 chứ không để 0. Theo chú thích trong mã, `analysisd` không giữ sự kiện của luật level 0 để đếm tần suất, nên nếu để 0 thì luật quét cổng 100220 không bao giờ nổ. Level 2 vừa đủ để được đếm, vừa thấp hơn 3 nên không ghi alert gây nhiễu.

- [ ] Ba cơ chế gom nhóm: `if_sid` (cha–con); `if_matched_sid` + `frequency` + `timeframe` (đếm số lần trong cửa sổ); `same_source_ip`, `same_user`, `same_field`, `different_field` (ràng buộc các sự kiện được đếm).

  **Giải thích:**
  > Wazuh có ba cơ chế để nối sự kiện với nhau. Bạn cần phân biệt rõ:
  >
  > - **`if_sid`**: quan hệ cha–con trên **cùng một sự kiện**. Luật con chỉ được xét khi luật cha đã khớp chính sự kiện đó. Ví dụ 100110 có `if_sid` 100100; 100131 có `if_sid` 100130.
  > - **`if_matched_sid` + `frequency` + `timeframe`**: đếm số lần một luật **đã khớp trong quá khứ gần**. Ví dụ 100120: `if_matched_sid` 100111, `frequency="6"`, `timeframe="120"`, tức 6 lần đăng nhập sai trong 120 giây.
  > - **`same_source_ip`, `same_user`, `same_field`, `different_field`**: ràng buộc các sự kiện được đếm phải giống hoặc khác nhau ở một trường. 100120 dùng `same_source_ip` và `same_user`. 100121 dùng `same_source_ip` và `different_field` trên `dstuser`, tức nhiều tài khoản khác nhau.
  >
  > Điểm dễ nhầm trong dự án:
  > - `same_user` ở 100120 là bắt buộc. Cả 100120 và 100121 cùng đếm 100111, mà `analysisd` dừng ở luật đầu tiên khớp. Thiếu `same_user` thì 100120 "ăn" hết sự kiện và 100121 không bao giờ nổ.
  > - Wazuh 4.9 không có tuỳ chọn `different_dstuser`; viết vậy sẽ báo lỗi "Invalid option". Phải dùng `<different_field>dstuser</different_field>` (mục 3.7).

- [ ] Giới hạn của luật Wazuh, cũng là lý do có lớp 3: một `if_matched_sid`, không ràng buộc thứ tự nhiều loại sự kiện, cửa sổ chỉ vài phút, trạng thái trong RAM, không đếm được số giá trị khác nhau.

  **Giải thích:**
  > Luật đếm tần suất của Wazuh đã là một dạng tương quan, nhưng có năm giới hạn. Mỗi giới hạn tương ứng với một khả năng của engine lớp 3:
  >
  > - **Chỉ một `if_matched_sid`**: một luật chỉ đếm được một loại sự kiện. Engine có kiểu `sequence` nhận nhiều giai đoạn, mỗi giai đoạn một bộ lọc riêng.
  > - **Không ràng buộc thứ tự** nhiều loại sự kiện. Wazuh không nói được "sai mật khẩu, rồi đăng nhập được, rồi xuất dữ liệu". Engine kiểm tra thứ tự bằng mốc thời gian sớm nhất, muộn nhất của từng giai đoạn.
  > - **Cửa sổ chỉ vài phút** (100120 là 120 giây, 100220 là 60 giây). Luật engine có cửa sổ từ 900 đến 7200 giây (15 phút đến 2 giờ).
  > - **Trạng thái nằm trong RAM** của `analysisd`. Engine không giữ trạng thái riêng mà truy vấn lại Indexer mỗi lần quét.
  > - **Không đếm được số giá trị khác nhau** của một trường so với ngưỡng. Engine có kiểu `distinct`, ví dụ `impossible_travel`: một tài khoản đăng nhập từ ít nhất 3 IP khác nhau trong 15 phút.
  >
  > Đây là lập luận cốt lõi cho câu hỏi "sao không viết luôn bằng luật Wazuh". Bạn cũng nên nói cái giá phải trả: lớp 3 quét theo chu kỳ 60 giây nên không tức thời như lớp 2.

- [ ] Trường tĩnh (srcip, dstuser, srcuser, status, url, id, action, data, extra_data…) gọi bằng thẻ riêng như `<srcip>`; dùng `<field name=...>` sẽ báo lỗi "is static". Trường tự đặt là trường động; dự án thêm tiền tố `erp.`, trên Indexer nằm ở `data.erp.*`.

  **Giải thích:**
  > Decoder bóc ra hai loại trường.
  >
  > **Trường tĩnh** là tên Wazuh định sẵn: `srcip`, `dstuser`, `srcuser`, `status`, `url`, `id`, `action`, `data`, `extra_data`... Trong luật, bạn phải gọi chúng bằng thẻ riêng như `<status>`, `<srcip>`. Nếu viết `<field name="extra_data">` thì Wazuh báo lỗi `Field 'extra_data' is static` (lỗi đã gặp, mục 3.7).
  >
  > **Trường động** là mọi tên do người viết decoder tự đặt. Chúng được gọi bằng `<field name="...">` và so khớp bằng biểu thức.
  >
  > Dự án đặt tiền tố `erp.` cho mọi trường nghiệp vụ, để chắc chúng là trường động và không đụng tên tĩnh. Ví dụ decoder `erpapp-export` lấy `erp.rows`, `erp.module`, `dstuser`, `srcip`, `erp.file`. Luật 100131 dùng `<field name="erp.rows" type="pcre2">^[1-9][0-9]{4,}$</field>`, tức từ 10.000 dòng trở lên. Trên Indexer, trường tĩnh nằm ở `data.srcip`, `data.dstuser`, còn trường động nằm ở `data.erp.*`. Luật YAML của engine gọi theo đường dẫn đầy đủ này.
  >
  > Điểm dễ nhầm: so khớp trường tĩnh là so chuỗi con. Vì vậy 100110 phải viết `<status>^OK$</status>`. Thiếu `^` và `$` thì `result=NOTOK` cũng bị coi là đăng nhập thành công.


### OpenSearch aggregation (cần để đọc engine)

- [ ] `terms` gom nhóm theo giá trị một trường.

  **Giải thích:**
  > **Aggregation** (truy vấn tổng hợp) là cách bảo Indexer đếm, nhóm, tính toán ngay trên kho dữ liệu, thay vì kéo từng tài liệu về. Nó giống bảng tổng hợp (pivot table) trong Excel.
  >
  > **`terms`** là phép gom nhóm theo giá trị của một trường. Mỗi nhóm gọi là một **bucket**, có `key` (giá trị) và `doc_count` (số tài liệu trong nhóm).
  >
  > Engine dùng `terms` trong cả ba kiểu luật:
  > - `threshold`: gom theo `group_by`, ví dụ `data.dstuser` ở `mass_data_export_by_user`, `agent.name` ở `noisy_agent_high_severity`.
  > - `distinct`: gom theo `data.dstuser`, rồi lồng thêm một `terms` trên `data.srcip` để liệt kê các IP khác nhau.
  > - `sequence`: gom theo `join_field` của luật, ví dụ `data.dstuser` hoặc `data.srcip`.
  >
  > Mỗi bucket chính là một "đối tượng" có thể bị cảnh báo: một tài khoản, một máy, một IP.

- [ ] `min` / `max` lấy mốc thời gian sớm nhất, muộn nhất trong nhóm.

  **Giải thích:**
  > **`min`** và **`max`** là phép tổng hợp lấy giá trị nhỏ nhất, lớn nhất của một trường trong mỗi nhóm. Engine dùng chúng trên `@timestamp`, trường thời gian của alert.
  >
  > Trong `engine.py`:
  > - Cả ba kiểu luật đều lấy `min` thành `first_seen`, mốc sự kiện sớm nhất của nhóm.
  > - Riêng `sequence` lấy thêm `max` thành `last_seen`, mốc muộn nhất.
  >
  > Hai mốc này dùng vào hai việc. Một là kiểm tra thứ tự giữa các giai đoạn của luật chuỗi: giai đoạn trước phải bắt đầu trước khi giai đoạn sau kết thúc, tức `first[i] ≤ last[i+1]` (mục 2.6.4). Hai là tính `_id` tất định để chống alert trùng: `bucket = floor(first_seen / window)` (mục 2.6.5).
  >
  > Điểm dễ nhầm: `@timestamp` của alert tương quan lấy theo thời điểm quét, nên trôi dần mỗi lần ghi đè. Vì vậy MTTD (thời gian phát hiện trung bình) không đo bằng trường này mà đo từ log của correlator.

- [ ] `top_hits` lấy vài tài liệu mẫu làm bằng chứng.

  **Giải thích:**
  > **`top_hits`** lấy ra vài tài liệu mẫu trong mỗi nhóm. Dự án dùng chúng làm **bằng chứng** đính kèm alert tương quan, để người đọc biết alert được ghép từ những sự kiện nào.
  >
  > Trong `engine.py`, luật `threshold` lấy `top_hits` với `size: 3`, mỗi mẫu chỉ giữ ba trường `rule.id`, `rule.description`, `agent.name`. Kết quả nằm trong `evidence.sample_alerts`.
  >
  > Luật `distinct` không dùng `top_hits`. Bằng chứng của nó là danh sách giá trị khác nhau (`distinct_values`) và số lượng (`distinct_count`), ví dụ ba IP mà một tài khoản đã đăng nhập từ đó.
  >
  > Vì sao quan trọng: một alert chỉ ghi "nghi ngờ rò rỉ dữ liệu" thì người trực vẫn phải tự đi tìm. Có bằng chứng kèm theo thì xử lý nhanh hơn.

- [ ] `min_doc_count` chỉ trả nhóm có ít nhất N tài liệu, tức lọc ngưỡng ngay trên Indexer.

  **Giải thích:**
  > **`min_doc_count`** là tham số của `terms`: chỉ trả về nhóm có ít nhất N tài liệu. Nói cách khác, ngưỡng được lọc ngay tại Indexer, Python chỉ nhận về những nhóm đã đủ ngưỡng.
  >
  > Trong engine:
  > - `threshold` đặt `min_doc_count` bằng `min_count` của luật. Ví dụ `mass_data_export_by_user` cần 5 lần xuất dữ liệu nhạy cảm trong 30 phút; `noisy_agent_high_severity` cần 20 alert mức từ 10 trở lên trong 15 phút.
  > - `sequence` đặt `min_doc_count` cho từng giai đoạn. Ví dụ giai đoạn đầu của `account_takeover_to_exfil` cần ít nhất 3 lần 100111.
  >
  > Điểm dễ nhầm: luật `distinct` không lọc bằng `min_doc_count`, vì ngưỡng của nó là số **giá trị khác nhau**, không phải số tài liệu. Engine đếm danh sách giá trị trong Python rồi so với `min_cardinality` (3 với `impossible_travel`).

- [ ] `size: 0` không kéo tài liệu về, chỉ lấy kết quả đếm.

  **Giải thích:**
  > Tham số **`size`** ở cấp truy vấn quy định số tài liệu Indexer trả về. Đặt **`size: 0`** nghĩa là không trả tài liệu nào, chỉ trả kết quả tổng hợp: các nhóm, số đếm, mốc thời gian.
  >
  > Mọi truy vấn của engine đều đặt `size: 0`. Engine không cần đọc từng alert. Nó chỉ cần biết tài khoản nào có bao nhiêu sự kiện, từ lúc nào đến lúc nào. Nhờ vậy dữ liệu truyền về rất nhỏ, dù cửa sổ dài tới 2 giờ.
  >
  > Đừng nhầm tham số này với `size` bên trong `terms`. Cái kia giới hạn số **nhóm** trả về, không phải số tài liệu (xem mục kế tiếp).

- [ ] Tham số `size` của `terms` giới hạn số nhóm; nhóm thừa bị bỏ mà không báo. Engine đặt `MAX_BUCKETS = 500`.

  **Giải thích:**
  > Bên trong phép `terms`, tham số **`size`** giới hạn số **nhóm** được trả về. Nếu số nhóm thật lớn hơn giới hạn, các nhóm thừa bị bỏ đi và Indexer **không báo gì**.
  >
  > Engine đặt `MAX_BUCKETS = 500` ở dòng 22 của `correlation/siem_correlator/engine.py`, dùng cho cả ba kiểu luật. Riêng phép `terms` lồng trong luật `distinct` (liệt kê IP của một tài khoản) có `size: 50`.
  >
  > Với SMB vài chục máy, vài chục tài khoản, 500 nhóm là dư. Đây là giới hạn cần nhớ khi mở rộng. Ví dụ một đợt quét từ rất nhiều IP có thể sinh hơn 500 nhóm trong một cửa sổ, khi đó có nhóm bị mất mà không ai biết.
  >
  > Hội đồng có thể hỏi "nếu vượt 500 thì sao". Bạn trả lời: các nhóm thừa bị bỏ im lặng; với quy mô của đề tài thì chưa chạm tới; khi mở rộng cần tăng giới hạn hoặc chia truy vấn (mục 1.6).


### Đặc thù SMB

- [ ] Mỗi ràng buộc dẫn tới một quyết định (Bảng 1.6): chi phí 0 nên dùng mã nguồn mở; không có SOC nên FP/ngày là chỉ số quan trọng nhất; một máy chủ nên chạy một node, `replicas: 0`, không HA; không ai trực 24/7 nên cần active response; có ứng dụng riêng nên phải tự viết decoder.

  **Giải thích:**
  > Bảng 1.6 nối mỗi ràng buộc của SMB với một quyết định thiết kế:
  >
  > - **Chi phí phần mềm bằng 0**: chỉ dùng mã nguồn mở, chọn Wazuh thay vì sản phẩm thương mại.
  > - **CNTT kiêm nhiệm, không có SOC**: ít thành phần, có sổ tay vận hành tiếng Việt. **Số cảnh báo giả mỗi ngày (FP/ngày)** là chỉ số quan trọng nhất. Một người đọc không xuể cảnh báo giả thì sẽ bỏ qua luôn cả cảnh báo thật.
  > - **Hạ tầng nhỏ, một máy chủ**: chạy một node, `number_of_replicas: 0`, không HA (High Availability, chạy dự phòng nhiều máy để một máy hỏng vẫn chạy tiếp). Replica là bản sao dự phòng của dữ liệu; chỉ có một node thì không có chỗ đặt bản sao. RAM tối thiểu 6 GB cho Docker.
  > - **Không ai trực 24/7**: cần active response tự chặn IP, không chỉ cảnh báo.
  > - **Có ứng dụng nội bộ ghi log riêng**: bắt buộc tự viết decoder và luật.
  >
  > Bảng này là "sợi chỉ đỏ" của đồ án. Khi hội đồng hỏi "vì sao không làm HA" hay "vì sao đo FP kỹ thế", bạn quay về đúng dòng tương ứng ở đây.


### Tự kiểm tra

- [ ] Vì sao alert "đăng nhập thành công" (level 3) vẫn được ghi, còn luật 100200 (level 2) thì không? *(Gợi ý: Xem `log_alert_level`, mục 1.5.3.)*

  <details><summary>Trả lời mẫu</summary>

  > Vì 100110 có level 3, bằng ngưỡng `log_alert_level = 3`, nên được ghi thành alert. Luật 100200 có level 2, thấp hơn ngưỡng, nên `analysisd` vẫn xử lý sự kiện nhưng không ghi alert.
  >
  > Ngưỡng này đặt trong khối `<alerts>` của `ossec.conf`. Chỉ alert được ghi mới sang Indexer, mới hiện trên Dashboard và mới tới được engine tương quan.
  >
  > Luật 100200 cố tình để level 2. Nó bắt mọi gói tin firewall chặn, nếu ghi hết sẽ gây nhiễu. Nó cũng không thể để level 0, vì luật quét cổng 100220 đếm nó bằng `if_matched_sid` (15 lần trong 60 giây, cùng IP), mà theo chú thích trong `local_rules.xml` thì `analysisd` không giữ sự kiện level 0 để đếm tần suất. Level 2 vừa được đếm, vừa không ghi. Khi đủ ngưỡng, 100220 ở level 10 mới sinh alert (mục 1.5.3).

  </details>

- [ ] `different_field` khác "đếm số giá trị khác nhau" ở chỗ nào? *(Gợi ý: Ví dụ A, B, A, B ở mục 2.6.2.)*

  <details><summary>Trả lời mẫu</summary>

  > `different_field` chỉ so sự kiện hiện tại với **sự kiện liền trước**, còn phép đếm số giá trị khác nhau xét **toàn bộ tập giá trị** trong cửa sổ.
  >
  > Lấy ví dụ một tài khoản đăng nhập lần lượt từ các IP. Chuỗi A, B, A, B: mỗi bước đều khác bước trước, nên `different_field` đếm đủ 4 lần dù thực ra chỉ có 2 IP. Chuỗi A, A, B, C có 3 IP thật, nhưng bị ngắt ngay ở bước A sang A.
  >
  > Engine có kiểu luật `distinct` để đếm đúng. Luật `impossible_travel` gom theo `data.dstuser`, liệt kê các `data.srcip` khác nhau, rồi so với `min_cardinality: 3`. Với A, B, A, B nó ra 2, không cảnh báo. Với A, A, B, C nó ra 3, có cảnh báo.
  >
  > Trong dự án, `different_field` vẫn dùng ở luật 100121 (rải mật khẩu trên nhiều tài khoản), nơi sai lệch kiểu này ít gây hại hơn (mục 1.5.3, 2.6.2).

  </details>

- [ ] Vì sao hệ thống chưa phát hiện được Lateral Movement? *(Gợi ý: Nghĩ xem hệ thống đang thu những loại log nào.)*

  <details><summary>Trả lời mẫu</summary>

  > Vì hệ thống không thu loại log cho thấy kẻ tấn công đi từ máy này sang máy khác trong mạng nội bộ.
  >
  > Lateral Movement (di chuyển ngang) để lại dấu vết ở tiến trình chạy trên máy và ở các kết nối giữa máy với máy. Muốn thấy, cần EDR hoặc công cụ như Sysmon, auditd, hoặc log Windows Security. Dự án hiện thu bốn nguồn: log ứng dụng ERP, log firewall biên gửi qua syslog, log hệ thống của 3 container Linux, và FIM. Firewall biên chỉ thấy lưu lượng ra vào mạng, không thấy máy nội bộ nói chuyện với nhau.
  >
  > Luật có sẵn của Wazuh có gắn T1021.004 cho đăng nhập SSH, nhưng đó chỉ là nhãn trên từng sự kiện. Hướng phát triển trong phần Kết luận là thêm log Windows Security và luật `distinct` theo `agent.name`, tức một tài khoản đăng nhập vào nhiều máy khác nhau (mục 1.4, Kết luận).

  </details>


---

## Tầng 2. Bài toán và mô hình lab

*Mục 1.8 – 1.13.*

Tầng này là nửa sau Chương 1, mục 1.8 – 1.13. Nó mô tả doanh nghiệp mẫu dựng trong lab, log nền, năm nhóm rủi ro, so sánh giải pháp và danh sách yêu cầu.

Bạn cần tầng này vì mọi con số ở Chương 4 đều đo trên lab này. Hiểu lab sinh dữ liệu thế nào thì mới hiểu con số nói được gì và không nói được gì. Lỗi tzdata ở đây cũng giải thích vì sao vài số liệu phải đo lại.

Đọc xong, bạn phải tự làm được: vẽ lại sơ đồ năm máy kèm nguồn log của từng máy; giải thích log nền và vai trò của `--audit`; kể lỗi tzdata cùng ảnh hưởng của nó; viết ra bốn dạng log ERP; nói vì sao chọn Wazuh và còn phải tự viết gì; nối mỗi yêu cầu CN, PCN với thành phần đáp ứng.

**Đọc gì:**

- Báo cáo mục 1.8 – 1.13
- `docker/agents/`: Dockerfile, `scripts/app-logger.py`, `config/erp01-localfile.xml`, `config/fim-realtime.xml`
- `docker/attacker/scripts/`

### Mô hình lab

- [ ] Không khảo sát doanh nghiệp thật; dựng doanh nghiệp mẫu trong lab để lặp lại được mọi phép thử.

  **Giải thích:**
  > Đồ án **không khảo sát một doanh nghiệp thật**. Thay vào đó, nó dựng một **doanh nghiệp mẫu** trong lab để đại diện cho SMB điển hình ở mục 1.8: vài chục máy trạm, vài máy chủ nội bộ, một ứng dụng bán hàng/kho tự phát triển hoặc thuê ngoài, một firewall ở biên mạng, không có đội an ninh riêng.
  >
  > Lý do chính là **lặp lại được phép thử**. Trong lab, cùng một kịch bản tấn công có thể chạy lại nhiều lần. Dự án đã đo Recall năm lần ở các thời điểm khác nhau. Lab cũng cho phép kiểm soát log nền, nên biết chắc trong đó không có tấn công khi đo cảnh báo giả.
  >
  > Cái giá phải trả là mọi con số đều là số liệu lab. Bạn cần nói thẳng điều này khi bị hỏi, thay vì tránh né. Mô hình thu nhỏ còn 3 endpoint, không phải vài chục máy.

- [ ] Năm máy (Bảng 1.7): erp01 máy chủ ERP, agent đọc `/var/log/erpapp/app.log`; fs01 file server, FIM realtime trên `/etc/erpapp`; pc01 máy trạm, agent mặc định; fw01 firewall không có máy thật, log iptables gửi qua syslog UDP 514; attacker (172.19.0.9) chỉ dùng khi diễn tập.

  **Giải thích:**
  > Lab có năm "máy" (Bảng 1.7):
  >
  > - **erp01**: máy chủ ứng dụng ERP. Agent đọc thêm tệp `/var/log/erpapp/app.log` theo cấu hình `docker/agents/config/erp01-localfile.xml`. Sự kiện quan tâm: đăng nhập, xuất dữ liệu, cấp quyền, sửa giá.
  > - **fs01**: file server. Bật **FIM realtime** trên `/etc/erpapp`. FIM (File Integrity Monitoring) là giám sát toàn vẹn tệp: báo khi tệp bị sửa. Realtime nghĩa là báo ngay, thay vì chờ lượt quét định kỳ. Cấu hình ở `config/fim-realtime.xml`.
  > - **pc01**: máy trạm nhân viên, agent cấu hình mặc định, chỉ gửi log hệ thống.
  > - **fw01**: firewall, **không có máy thật**. Log định dạng iptables do `scripts/simulate_attack.py` sinh với tên máy `fw01` và gửi qua syslog UDP 514 vào manager.
  > - **attacker**: máy tấn công, chỉ dùng khi diễn tập. IP ghi nhận trong các lần đo là 172.19.0.9. Script trong `docker/attacker/scripts/`: `brute.sh`, `spray.sh`, `recon.sh`, `privesc.sh`, `full-attack.sh`.
  >
  > Điểm dễ nhầm: fw01 và attacker không cài agent. Ba endpoint được giám sát chỉ là erp01, fs01, pc01. Vì vậy báo cáo nói "3 endpoint", không phải 5.

- [ ] "Máy" trong lab là container Ubuntu 22.04, không phải máy ảo. Biết container khác máy ảo ở đâu.

  **Giải thích:**
  > Mỗi "máy" trong lab là một **container** chạy image Ubuntu 22.04 (`docker/agents/Dockerfile`), không phải máy ảo.
  >
  > **Máy ảo** (VM) giả lập cả một máy tính, có nhân hệ điều hành (kernel) riêng, chạy trên phần mềm ảo hoá. **Container** chỉ là một nhóm tiến trình được cô lập, **dùng chung kernel với máy chủ**. Vì vậy container khởi động nhanh và tốn ít RAM. Nhờ đó cả stack Wazuh lẫn ba endpoint chạy được trên một VPS khoảng 8 GB RAM.
  >
  > Dùng chung kernel kéo theo vài hệ quả thấy được trong dự án:
  > - `rsyslog` trong container phải tắt module đọc log kernel (`imklog`), vì container không đọc được log kernel.
  > - Active response chạy `iptables` trong container cần quyền `NET_ADMIN`. Quyền này chỉ sửa bảng lọc gói trong network namespace (không gian mạng riêng) của chính container, không đụng tới firewall của VPS.
  > - Lab không có endpoint Windows. Phần Windows mới dừng ở hướng dẫn cài agent (mục 3.5.2).
  >
  > Hội đồng có thể hỏi "container có giống máy thật không". Bạn trả lời: đủ giống ở tầng log ứng dụng và log đăng nhập; khác ở tầng kernel và phần cứng.

- [ ] app-logger trong erp01 sinh log nghiệp vụ lành tính theo nhịp ngày/đêm: hoạt động của người dùng chỉ có vào ngày thường, giờ hành chính; tác vụ đêm khoảng 01:05 chạy cả cuối tuần nhưng chỉ khớp luật level 2 nên không thành alert. Đã kiểm tra bằng `--audit` để không tự kích hoạt luật tấn công. Đây là log nền để đo cảnh báo giả.

  **Giải thích:**
  > **Log nền** là log hoạt động bình thường, không có tấn công. Nó cần để đo cảnh báo giả: nếu hệ thống báo động trên log nền thì đó là báo động giả.
  >
  > Log nền do `docker/agents/scripts/app-logger.py` sinh, chạy sẵn trong erp01 và ghi vào `/var/log/erpapp/app.log`. Nhân viên ảo chỉ làm việc thứ Hai đến thứ Sáu, 07:30–17:00, có cao điểm sáng, chiều và nghỉ trưa. Ngoài ra mỗi đêm lúc khoảng 01:05 có một tác vụ chạy ngầm của máy chủ, không đăng nhập, chỉ khớp luật level 2 nên không thành alert.
  >
  > Script có một "hàng rào" giữ mọi con số dưới ngưỡng luật, ví dụ:
  > - xuất tối đa 9.500 dòng, dưới ngưỡng 10.000 của 100131;
  > - tối đa 2 lần sai mật khẩu mỗi tài khoản trong 1 giờ;
  > - mỗi người tối đa 2 IP, dưới ngưỡng 3 của `impossible_travel`;
  > - không bao giờ cấp quyền admin.
  >
  > Lệnh `python3 app-logger.py --audit 14` mô phỏng 14 ngày bằng đồng hồ ảo, rồi in OK hoặc FAIL cho từng hàng rào.
  >
  > Điểm hội đồng dễ bắt: log nền được thiết kế để nằm dưới ngưỡng, nên FP = 0 phần nào là do thiết kế. Bạn nên tự nói ra điều này. Đó cũng là lý do báo cáo gọi phép đo là "vòng tròn" (mục 4.9).

- [ ] Lỗi tzdata: image thiếu `tzdata` nên container chạy giờ UTC. Từ 18/10 đến 22/11, log "giờ hành chính" rơi vào 14:30 – 24:00 giờ Việt Nam và đăng nhập buổi tối bị gắn 100122. Sửa 22/11 lúc 20:45; ảnh hưởng số liệu ở mục 4.5 và 4.7.

  **Giải thích:**
  > **tzdata** là gói chứa dữ liệu múi giờ của Linux. Image endpoint ban đầu thiếu gói này. Vì vậy biến `TZ=Asia/Ho_Chi_Minh` trong `docker-compose.yml` không có tác dụng, và đồng hồ trong container chạy theo UTC, chậm 7 giờ so với giờ Việt Nam.
  >
  > Hệ quả: app-logger tưởng mình sinh log "giờ hành chính 07:30–17:00", nhưng thực ra rơi vào 14:30–24:00 giờ Việt Nam. Các lần đăng nhập lành tính từ 17:30 trở đi bị luật 100122 (đăng nhập ngoài giờ, level 6) bắt, thay vì 100110. Mỗi ngày làm việc có 64–110 alert 100122 như vậy; cả cửa sổ đo có khoảng 1.900 lần.
  >
  > Lỗi kéo dài từ 18/10 đến 22/11/2026. Ngày 22/11, tzdata được cài vào image, áp dụng từ 20:45. Script `vps-deploy.sh` thêm bước kiểm tra đồng hồ +07 của từng endpoint.
  >
  > Ảnh hưởng (mục 4.5, 4.7): FP = 0 vẫn đúng với bộ luật lúc đo, vì lớp 3 lúc đó chưa dùng 100122. Sau khi thêm 100122/100123 vào bộ lọc ngày 20/11, FP được kiểm tra lại bằng `scripts/replay_fp.py` (0 finding) và đo trực tiếp 77 giờ trên log đúng giờ (0 alert).
  >
  > Đừng nhầm với một lỗi giờ khác: `<time>` và `<weekday>` của luật trên manager so theo UTC, nên khung giờ trong 100122 đã phải trừ 7 giờ (mục 3.7).

- [ ] Bốn loại log ERP và trường của từng loại: `AUTH result= user= srcip= reason= path=`, `EXPORT rows= module= user= srcip= file=`, `PERM action= role= target= user= srcip=`, `TXN action= order= old= new= user= srcip=`.

  **Giải thích:**
  > Log ERP có dạng cặp **khoá=giá trị** sau tên chương trình `erpapp`. Có bốn loại, và decoder gán mỗi giá trị vào một trường:
  >
  > - `AUTH result= user= srcip= reason= path=`: đăng nhập. Gán thành `status`, `dstuser`, `srcip`, `erp.reason`, `url`.
  > - `EXPORT rows= module= user= srcip= file=`: xuất dữ liệu. Gán thành `erp.rows`, `erp.module`, `dstuser`, `srcip`, `erp.file`.
  > - `PERM action= role= target= user= srcip=`: cấp quyền. Gán thành `erp.action`, `erp.role`, `dstuser`, `srcuser`, `srcip`.
  > - `TXN action= order= old= new= user= srcip=`: giao dịch, ví dụ sửa giá. Gán thành `erp.action`, `erp.order`, `erp.old_price`, `erp.new_price`, `srcuser`, `srcip`.
  >
  > Quy ước: `dstuser` là tài khoản bị tác động, `srcuser` là người thực hiện. Vì vậy ở PERM, `target` mới là `dstuser`, còn `user` là `srcuser`. Luật `account_takeover_to_exfil` nối AUTH với EXPORT qua `data.dstuser` của cùng một tài khoản.
  >
  > Điểm dễ nhầm: regex rất chặt. `module`, `action`, `role` chỉ nhận chữ, số, gạch dưới; các trường khác không được có khoảng trắng; TXN bắt buộc có `old=` và `new=` dạng số. Sai một chút thì dòng log rơi xuống luật 100101 (không decode được).


### Rủi ro, giải pháp, yêu cầu

- [ ] Năm nhóm rủi ro và luật bắt từng nhóm (Bảng 1.8): chiếm tài khoản, mã độc, rò rỉ dữ liệu, gian lận nội bộ, dò quét từ ngoài.

  **Giải thích:**
  > Bảng 1.8 nêu năm nhóm rủi ro, dấu hiệu trong log và luật bắt từng nhóm:
  >
  > - **Chiếm tài khoản**: nhiều lần đăng nhập sai rồi thành công; một tài khoản đăng nhập từ nhiều IP. Luật 100120, 100121, `brute_force_then_success`, `impossible_travel`.
  > - **Mã độc, ransomware**: một máy sinh nhiều cảnh báo mức cao; tệp hệ thống bị sửa. Luật `noisy_agent_high_severity` (từ 20 alert mức 10 trở lên trong 15 phút trên một máy) và FIM.
  > - **Rò rỉ dữ liệu khách hàng**: xuất dữ liệu hàng loạt, lặp lại nhiều lần. Luật 100130, 100131, `mass_data_export_by_user`, `account_takeover_to_exfil`.
  > - **Gian lận, lạm quyền nội bộ**: cấp quyền quản trị, sửa giá đơn hàng, đăng nhập ngoài giờ. Luật 100140, 100141, 100150, 100122, 100123, `privilege_then_config_change`.
  > - **Dò quét từ bên ngoài**: nhiều gói tin bị firewall chặn trong thời gian ngắn. Luật 100220, `scan_then_login_attempt`.
  >
  > Mẹo nhớ: luật có số là lớp 2, luật có tên tiếng Anh viết thường là lớp 3. Mỗi nhóm rủi ro đều có ít nhất một luật ở mỗi lớp, trừ nhóm mã độc chỉ dựa vào FIM và một luật đếm chung.

- [ ] So sánh 5 giải pháp (Bảng 1.9): Wazuh, Graylog, ELK, Security Onion, Splunk Free. Chọn Wazuh vì gom sẵn agent, ruleset, FIM, SCA, phát hiện lỗ hổng, active response trong một sản phẩm.

  **Giải thích:**
  > Bảng 1.9 so sánh định tính năm phương án theo ba tiêu chí rút ra từ mục 1.7: chi phí phần mềm, agent và luật có sẵn, độ phức tạp vận hành.
  >
  > - **Wazuh**: mã nguồn mở. Có sẵn agent đa nền tảng, bộ luật, FIM, SCA (đánh giá cấu hình an ninh), phát hiện lỗ hổng, active response. Độ phức tạp trung bình, dựng bằng một bộ Docker Compose.
  > - **Graylog**: mạnh về quản lý log, nhưng luật phát hiện phần lớn phải tự xây; tính năng an ninh nâng cao thuộc bản trả phí.
  > - **ELK thuần** (Elasticsearch, Logstash, Kibana): phải tự tích hợp thu thập và tự xây luật; nhiều thành phần rời nên vận hành phức tạp.
  > - **Security Onion**: thiên về giám sát mạng, tốn tài nguyên, cần cổng mirror lưu lượng.
  > - **Splunk Free**: miễn phí nhưng giới hạn dung lượng nạp mỗi ngày và thiếu tính năng của bản trả phí.
  >
  > Đồ án chọn Wazuh vì nó gom nhiều chức năng vào **một sản phẩm**, nên người vận hành duy nhất phải học ít thành phần hơn.
  >
  > Điểm cần thừa nhận nếu bị hỏi: đây là so sánh định tính dựa trên tính năng. Đồ án không dựng và đo thử bốn phương án còn lại.

- [ ] Hai thứ Wazuh còn thiếu nên phải tự viết: decoder cho log riêng; tương quan theo thứ tự và đếm số giá trị khác nhau.

  **Giải thích:**
  > Wazuh có sẵn vẫn thiếu hai năng lực mà bài toán cần, nên đồ án phải tự viết hai phần (mục 1.12):
  >
  > - **Decoder và luật cho log riêng**: Wazuh không hiểu sẵn định dạng `erpapp: AUTH result=... user=...` của ứng dụng ERP. Không có decoder thì các dòng này không được bóc trường và không luật nào khớp. Phần này là lớp 2, nằm trong `custom/`, đáp ứng yêu cầu CN03 và CN04.
  > - **Tương quan theo thứ tự và đếm số giá trị khác nhau**: luật Wazuh chỉ đếm một loại sự kiện trong vài phút. Nó không nói được "sai mật khẩu, rồi đăng nhập được, rồi xuất dữ liệu", và không đếm được "3 IP khác nhau". Phần này là lớp 3, engine trong `correlation/`, đáp ứng CN05.
  >
  > Hai phần này chính là đóng góp riêng của đồ án. Khi hội đồng hỏi "em dùng Wazuh có sẵn thì em làm gì thêm", bạn trả lời bằng hai ý trên, kèm lý do kỹ thuật ở mục 1.5.3.

- [ ] Yêu cầu CN01 – CN08 và PCN01 – PCN07: biết mỗi yêu cầu do cái gì đáp ứng (ví dụ PCN07 "không alert trùng" do `_id` tất định).

  **Giải thích:**
  > Yêu cầu chức năng (CN, hệ thống phải làm gì) và yêu cầu phi chức năng (PCN, hệ thống phải tốt ra sao). Mỗi yêu cầu gắn với một thành phần (Bảng 1.10, 1.11):
  >
  > - CN01 thu log Windows, Linux: agent Wazuh, cổng 1514/1515.
  > - CN02 nhận log thiết bị không cài agent: syslog UDP 514, giới hạn dải IP nguồn.
  > - CN03 hiểu log ERP: decoder `erpapp` và bốn decoder con.
  > - CN04 phát hiện dò, rải mật khẩu, xuất dữ liệu, cấp quyền, sửa giá, ngoài giờ, quét cổng: luật 100110–100220.
  > - CN05 phát hiện chuỗi hành vi: engine tương quan, 7 luật YAML.
  > - CN06 tự chặn IP: active response `firewall-drop`, 600 giây.
  > - CN07 trực quan hoá: dashboard sinh bằng `build_dashboard.py`.
  > - CN08 báo khi decoder hỏng: luật 100101, 100102.
  > - PCN01 chi phí 0: toàn mã nguồn mở.
  > - PCN02 một lệnh: `scripts/deploy.sh`.
  > - PCN03 máy phổ thông: RAM từ 6 GB cho Docker, đĩa trống từ 20 GB, heap Indexer 1 GB.
  > - PCN04 một người vận hành: sổ tay tiếng Việt.
  > - PCN05 không lộ cổng quản trị: bind 127.0.0.1, vào qua SSH tunnel.
  > - PCN06 sửa luật không sửa mã: luật YAML.
  > - PCN07 không alert trùng: `_id` tất định.
  >
  > PCN07 cần hiểu kỹ. Correlator quét mỗi 60 giây nhưng cửa sổ dài tới 7200 giây, nên các lần quét chồng lên nhau. `_id = sha1(rule_id|key|bucket)` với `bucket = floor(first_seen / window)`. Lần quét sau tính ra cùng `_id` và ghi đè, nên một sự cố chỉ có một alert (mục 2.6.5).

- [ ] Vulnerability Detector bị tắt trên VPS vì dữ liệu CVE chiếm khoảng 19 GB đĩa.

  **Giải thích:**
  > **Vulnerability Detector** là tính năng của Wazuh đối chiếu danh sách gói phần mềm cài trên máy với cơ sở dữ liệu lỗ hổng công khai **CVE**, để báo máy nào đang dùng phiên bản có lỗ hổng.
  >
  > Trên VPS, dữ liệu CVE mà tính năng này tải về chiếm khoảng 19 GB. Ngày 18/10/2026, đĩa VPS đầy 100%. Đồ án tắt tính năng lúc 20:19 cùng ngày, dọn dữ liệu, đĩa về 44%, rồi đặt lại mốc cửa sổ đo (cửa sổ bắt đầu 20:40:10). Trong `ossec.conf`, khối `<vulnerability-detection>` đặt `<enabled>no</enabled>`. VPS có 46 GB đĩa.
  >
  > Vì sao cần nhớ: phát hiện lỗ hổng là một trong những lý do chọn Wazuh ở mục 1.12, nhưng trong đợt đo nó lại bị tắt. Hội đồng có thể hỏi điểm này. Bạn trả lời thẳng: với đĩa nhỏ, tính năng này tốn quá nhiều chỗ; khi áp dụng thật cần đĩa lớn hơn hoặc cân nhắc bật lại. Đây cũng là ví dụ thực tế cho rủi ro đầy đĩa nêu ở mục vòng đời log.


### Tự kiểm tra

- [ ] Log nền là gì, ai sinh ra, vì sao phải kiểm tra bằng `--audit`? *(Gợi ý: Mục 1.9.)*

  <details><summary>Trả lời mẫu</summary>

  > Log nền là log hoạt động bình thường của doanh nghiệp, không chứa tấn công. Nó do script `app-logger.py` chạy sẵn trong container erp01 sinh ra, ghi vào `/var/log/erpapp/app.log`.
  >
  > Log nền cần cho phép đo cảnh báo giả. Mọi alert lớp 3 xuất hiện trên log nền đều bị tính là cảnh báo giả. Vì vậy phải chắc chính log nền không tự kích hoạt luật tấn công. Nếu không, con số FP đo được sẽ phản ánh lỗi của bộ sinh log chứ không phản ánh chất lượng luật.
  >
  > Chế độ `--audit` mô phỏng nhiều ngày bằng đồng hồ ảo rồi kiểm tra từng "hàng rào": số dòng xuất dưới 10.000, số lần sai mật khẩu, số IP mỗi người, không cấp quyền admin, không đăng nhập ngoài giờ. Hàng rào nào bị vượt sẽ hiện FAIL (mục 1.9).

  </details>

- [ ] Vì sao cuối tuần đo được 0 alert và con số đó ít ý nghĩa? *(Gợi ý: Xem app-logger sinh hoạt động vào những ngày nào (mục 4.5).)*

  <details><summary>Trả lời mẫu</summary>

  > Cuối tuần đo được 0 alert vì app-logger không sinh hoạt động người dùng nào vào thứ Bảy và Chủ nhật, nên không có gì để báo.
  >
  > Trong cửa sổ đo 26–30/11/2026, 48 giờ cuối tuần 28–29/11 có 0 alert lớp 1–2. Lớp 3 vì thế cũng không có đầu vào để xử lý. Ở đợt đo trước, khoảng 12 alert mỗi ngày cuối tuần chủ yếu là cảnh báo rootcheck giả của luật 510, nay đã bị luật 100300 lọc.
  >
  > Con số này chỉ xác nhận một điều: hệ thống không tự sinh cảnh báo khi không có hoạt động. Nó chưa kiểm tra trường hợp quan trọng hơn là nhân viên đăng nhập hợp lệ vào cuối tuần, tức alert 100123, có làm lớp 3 báo nhầm hay không. Nó cũng không phản ánh tải cuối tuần của một doanh nghiệp thật (mục 4.5, 4.7).

  </details>

- [ ] Hội đồng hỏi "đã khảo sát doanh nghiệp nào chưa" thì trả lời thế nào? *(Gợi ý: Mục 1.8.)*

  <details><summary>Trả lời mẫu</summary>

  > Em trả lời thẳng là chưa. Đồ án không khảo sát doanh nghiệp cụ thể nào, mà dựng một doanh nghiệp mẫu trong lab để đại diện cho SMB điển hình.
  >
  > Doanh nghiệp mẫu dựa trên đặc điểm chung ở mục 1.8: vài chục máy trạm, vài máy chủ, một ứng dụng bán hàng/kho riêng, firewall biên, không có đội an ninh. Lý do chọn lab là lặp lại được mọi phép thử: chạy lại cùng kịch bản nhiều lần và kiểm soát được log nền.
  >
  > Em cũng nói rõ hệ quả: số liệu là số liệu lab, ERP là mô phỏng, FP chưa đo trên log thật. Phần Kiến nghị đã nêu các việc bắt buộc trước khi áp dụng, trong đó có chạy hai tuần ở chế độ quan sát để hiệu chỉnh ngưỡng và tích hợp với ứng dụng thật (mục 1.8).

  </details>


---

## Tầng 3. Kiến trúc và đường đi của một dòng log

*Mục 2.1 – 2.3 và 2.7.*

Tầng này vẽ bản đồ của cả hệ thống. Bạn sẽ biết hệ thống có những container nào, mỗi container mở cổng gì, và một dòng log đi qua những chặng nào trước khi hiện lên dashboard. Container là một gói chạy riêng chứa một chương trình cùng mọi thứ nó cần, giống một căn phòng riêng trong cùng một ngôi nhà.

Bạn cần nắm tầng này trước, vì mọi câu hỏi về luật, tương quan hay sự cố đều quy về việc dòng log đang dừng ở chặng nào. Nguồn chính là mục 2.1, 2.2, 2.3, 2.7 của báo cáo và hai tệp `docker-compose.yml`, `ossec.conf`.

Đọc xong, bạn phải tự vẽ được Hình 2.1 trên giấy, kể được bốn container và cổng của chúng, phân biệt được ba lớp phát hiện và hai index, và nói được khi một thành phần tắt thì phần nào còn chạy.

**Đọc gì:**

- Báo cáo mục 2.1, 2.2, 2.3, 2.7
- `docker/single-node/docker-compose.yml`
- `docker/single-node/config/wazuh_manager/ossec.conf`
- `docs/adr/0001-kien-truc-tong-the.md`
- `docs/giao-trinh-hieu-he-thong.md`, Chương 0: truy vết một dòng log qua 10 chặng (phần quý nhất của tệp)

### Thành phần

- [ ] Bốn container và cổng (Bảng 2.1): manager 1514/tcp (agent gửi log), 1515/tcp (agent đăng ký), 514/udp (syslog), 55500→55000 (API); indexer 9200; dashboard 443→5601; correlator không mở cổng. `55500→55000` nghĩa là cổng 55500 của máy chủ chuyển vào cổng 55000 trong container.

  **Giải thích:**
  > Hệ thống gồm bốn container, khai báo trong `docker/single-node/docker-compose.yml` (Bảng 2.1). Cổng là số hiệu để một chương trình nhận kết nối, giống số phòng trong một toà nhà.
  >
  > - `wazuh.manager`: nhận log, chạy decoder và luật, sinh alert. Cổng 1514/tcp nhận sự kiện agent gửi lên, 1515/tcp cho agent đăng ký lần đầu (dịch vụ authd), 514/udp nhận syslog từ thiết bị mạng, `55500:55000` cho Wazuh API.
  > - `wazuh.indexer`: kho lưu và tìm kiếm alert, dựa trên OpenSearch, cổng 9200.
  > - `wazuh.dashboard`: giao diện web, cổng `443:5601`.
  > - `correlator`: engine tương quan viết bằng Python, không mở cổng nào vì nó chỉ gọi ra Indexer.
  >
  > Cách viết `55500:55000` nghĩa là cổng 55500 của máy chủ chuyển vào cổng 55000 trong container. Lý do đổi số ghi ngay trong tệp compose: Windows giữ sẵn dải 54997–55096 nên không bind được 55000 trên máy cá nhân. Bên trong mạng Docker, dashboard vẫn gọi `https://wazuh.manager:55000`.
  >
  > Ba container Wazuh có `restart: always`, correlator có `unless-stopped`. Trên VPS, lớp ghi đè `docker-compose.vps.yml` bind 514/udp, 55500, 9200 và 443 vào `127.0.0.1`, nên chỉ vào được qua SSH tunnel (Bảng 3.5).

- [ ] Vì sao correlator là container riêng: luật YAML độc lập với XML của Wazuh, sửa ngưỡng không cần khởi động lại manager, mã Python ngắn giải thích được từng dòng, chỉ cần `requests` và `PyYAML`.

  **Giải thích:**
  > Correlator là engine tương quan: chương trình đọc nhiều alert rời rạc rồi ghép chúng thành một chuỗi tấn công. Đồ án cho nó chạy trong container riêng, giao tiếp với Indexer qua REST API (các yêu cầu HTTP), thay vì nhúng vào manager hay viết thành plugin.
  >
  > Mục 2.1 nêu ba lý do:
  > - Tách miền lỗi. Miền lỗi là phạm vi bị ảnh hưởng khi một phần hỏng. Correlator dừng thì manager vẫn chạy.
  > - Luật tương quan viết bằng YAML trong `correlation/rules/`, độc lập với luật XML của Wazuh. Đổi ngưỡng không cần khởi động lại manager. Theo `__main__.py`, luật được nạp một lần lúc khởi động, nên chỉ cần khởi động lại correlator.
  > - Mã Python ngắn, chỉ phụ thuộc `requests` (gửi yêu cầu HTTP) và `PyYAML` (đọc tệp YAML), nên bạn giải thích được từng dòng.
  >
  > Trong `docker-compose.yml`, thư mục luật được mount chỉ đọc vào `/app/rules`, và `POLL_INTERVAL` là 60 giây.
  >
  > Hội đồng có thể hỏi vì sao không dùng luật đếm tần suất có sẵn của Wazuh. Câu trả lời nằm ở mục 1.5.3: cơ chế đó chỉ nhận một `if_matched_sid`, không ràng buộc được thứ tự nhiều chặng, cửa sổ chỉ hợp ở mức vài phút và trạng thái nằm trong RAM của analysisd.

- [ ] `depends_on` của Docker chỉ chờ container khởi động, không chờ dịch vụ sẵn sàng; vì vậy correlator tự chờ Indexer tối đa 30 lần × 10 giây.

  **Giải thích:**
  > `depends_on` là khai báo trong `docker-compose.yml` để Docker khởi động container này sau container kia. Correlator có `depends_on: wazuh.indexer`.
  >
  > Điểm dễ nhầm: Docker chỉ chờ container Indexer được bật lên, không chờ OpenSearch bên trong sẵn sàng nhận truy vấn. Indexer cần một lúc mới trả lời được ở cổng 9200, nên correlator có thể chạy trước khi Indexer dùng được. Giống việc quán đã mở cửa nhưng bếp chưa nấu xong.
  >
  > Vì vậy correlator tự chờ. Trong `correlation/siem_correlator/__main__.py`, vòng `for attempt in range(30)` gọi `client.ping()`. Chưa được thì ghi log `Cho Wazuh Indexer... (n/30)` rồi ngủ 10 giây. Tổng thời gian chờ tối đa khoảng 5 phút. Hết 30 lần vẫn không có phản hồi, correlator ghi `Indexer khong phan hoi, thoat` và thoát với mã 1. Khi đó chính sách `restart: unless-stopped` cho Docker khởi động lại nó.
  >
  > Chi tiết này cho thấy bạn hiểu khác biệt giữa "container đã chạy" và "dịch vụ đã sẵn sàng". Đây là lỗi khởi động hay gặp với các stack Docker có nhiều thành phần (mục 2.1).

- [ ] Ba lớp phát hiện (Bảng 2.2): mỗi lớp nằm ở đâu, bắt được gì, giới hạn gì; lớp 3 chạy theo chu kỳ 60 giây. Cách nhớ: cảm biến có sẵn, cảm biến lắp thêm, người bảo vệ ghép các sự kiện thành câu chuyện.

  **Giải thích:**
  > Ba lớp phát hiện là ba tầng luật chồng lên nhau, lớp trên bù cho giới hạn của lớp dưới (Hình 2.2, Bảng 2.2).
  >
  > - Lớp 1, ruleset Wazuh có sẵn, nằm trong image manager. Bắt tấn công đã biết trên hệ điều hành và dịch vụ phổ biến, ví dụ đăng nhập SSH thất bại. Giới hạn: không hiểu log của ứng dụng riêng.
  > - Lớp 2, decoder và luật tự viết trong `custom/`. Bắt sự kiện ERP, dò và rải mật khẩu, xuất dữ liệu, leo thang quyền, quét cổng. Giới hạn: mỗi luật chỉ nhìn một nguồn log, cửa sổ từ vài giây tới vài phút.
  > - Lớp 3, engine tương quan trong `correlation/`. Đọc alert của lớp 1 và 2 từ Indexer, ghép chuỗi hành vi qua nhiều nguồn log với cửa sổ 15 phút đến 2 giờ. Giới hạn: chạy theo chu kỳ 60 giây nên không tức thời.
  >
  > Cách nhớ của báo cáo: lớp 1 là cảm biến có sẵn của nhà sản xuất, lớp 2 là cảm biến lắp thêm cho đúng thiết bị, lớp 3 là người bảo vệ ghép các sự kiện rời rạc thành một câu chuyện.
  >
  > Hội đồng hay hỏi vị trí chạy: lớp 1 và 2 chạy bên trong manager, lớp 3 chạy ngoài manager và phụ thuộc Indexer. Một luật đơn lẻ chỉ thấy "có người gõ sai mật khẩu". Lớp 3 mới thấy "bị dò mật khẩu, rồi đăng nhập được, rồi mang dữ liệu đi".


### Luồng dữ liệu

- [ ] Ba đường vào: agent (mã hoá, đăng ký có mật khẩu trên VPS); syslog UDP (không xác thực, IP nguồn giả mạo được, chỉ lọc bằng `allowed-ips`); agent đọc tệp log ERP (khối `erp01-localfile.xml`).

  **Giải thích:**
  > Log đi vào manager qua ba đường (mục 2.3).
  >
  > - Agent: chương trình nhỏ cài trên từng máy, thu log tại chỗ rồi gửi về. Agent đăng ký một lần qua cổng 1515/tcp (dịch vụ authd), sau đó gửi sự kiện đã mã hoá qua 1514/tcp. Bản lab đặt `use_password=no` để agent tự đăng ký. Bản VPS (`ossec.vps.conf`) bật mật khẩu đăng ký vì 1514/1515 có thể phải mở ra Internet.
  > - Syslog UDP 514: đường cho thiết bị không cài được agent như router, firewall, NAS. Syslog là chuẩn gửi log dạng văn bản. UDP là kiểu gửi không bắt tay và không xác thực. Manager chỉ lọc theo IP nguồn bằng `allowed-ips`, hiện cho phép ba dải mạng riêng `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. IP nguồn của gói UDP giả mạo được, nên bộ lọc này yếu.
  > - Agent đọc tệp log ERP: khối `docker/agents/config/erp01-localfile.xml` thêm một `<localfile>` vào `ossec.conf` phía agent, để đọc `/var/log/erpapp/app.log` với `log_format syslog`.
  >
  > Dễ nhầm: các script tấn công ở Chương 4 gửi log qua syslog UDP vào manager, còn log nền của ERP đi qua agent erp01. Log ERP đi đường nào thì cũng gặp cùng decoder `erpapp` và cùng bộ luật.

- [ ] Hai index: `wazuh-alerts-*` (lớp 1–2, Filebeat ghi) và `siem-correlated-YYYY.MM.DD` (lớp 3, correlator ghi).

  **Giải thích:**
  > Index là một "ngăn tủ" trong Indexer chứa các bản ghi cùng loại để tìm kiếm nhanh. Hệ thống dùng hai họ index (Bảng 2.9).
  >
  > - `wazuh-alerts-*`: alert của lớp 1 và lớp 2. Bên ghi là Filebeat, một chương trình chạy bên trong container manager, đọc tệp `alerts.json` rồi đẩy sang Indexer qua TLS có chứng chỉ.
  > - `siem-correlated-YYYY.MM.DD`: alert lớp 3, mỗi ngày một index. Bên ghi là correlator, qua lớp `IndexerSink`. Template, tức khuôn quy định kiểu dữ liệu của các trường, do correlator tự tạo khi khởi động (khai báo trong `correlation/siem_correlator/sinks.py`).
  >
  > Dấu `*` nghĩa là "mọi index có tên bắt đầu như vậy", vì mỗi ngày sinh một index mới.
  >
  > Tách hai index giúp người vận hành xem riêng alert lớp 3, vốn ít và có ngữ cảnh, tách khỏi trung bình 147 alert lớp 1–2 mỗi ngày (mục 4.7). Correlator chỉ truy vấn `wazuh-alerts-*` và chỉ ghi `siem-correlated-*`, nên nó không đọc lại kết quả của chính mình. Dashboard đọc cả hai.

- [ ] Indexer một node, `number_of_replicas: 0`, heap 1 GB. Chưa có ISM nên index tăng mãi.

  **Giải thích:**
  > Indexer chạy một node, tức một máy OpenSearch duy nhất, không có cụm. `number_of_replicas: 0` nghĩa là mỗi phần dữ liệu (shard) chỉ có một bản, không có bản sao dự phòng. Trong mã, giá trị này ghi rõ ở template của `siem-correlated-*` trong `sinks.py`. Với một node, bản sao cũng không có chỗ đặt, vì OpenSearch không đặt bản sao cùng node với bản chính (chưa kiểm chứng trong dự án).
  >
  > Heap là vùng RAM mà Java dành cho OpenSearch. `docker-compose.yml` đặt `OPENSEARCH_JAVA_OPTS: "-Xms1g -Xmx1g"`, tức heap cố định 1 GB. Trong 30,8 ngày đo, heap cao nhất 79%. Mục 3.9.3 đặt mức cần xử lý khi heap vượt 85%.
  >
  > ISM (Index State Management) là chính sách tự xoá hoặc thu gọn index cũ. Hệ thống chưa có ISM, nên `wazuh-alerts-*` và `siem-correlated-*` tăng không giới hạn. Dung lượng đo được khoảng 398 KB/ngày với 3 endpoint, nên trong lab chưa thành vấn đề.
  >
  > Hội đồng có thể hỏi về rủi ro: hỏng đĩa là mất dữ liệu, còn đĩa sẽ đầy dần nếu chạy lâu. Báo cáo coi cấu hình một node là điểm đầu tiên cần nâng khi mở rộng, và đề xuất ISM xoá index cũ hơn N ngày (mục 2.7, phần Hạn chế).

- [ ] Vẽ được trên giấy đường đi của một dòng `AUTH result=FAILED`: app-logger ghi `app.log`, agent gửi qua 1514, remoted nhận, analysisd chạy decoder `erpapp-auth` rồi luật 100111, ghi `alerts.json`, Filebeat đẩy sang `wazuh-alerts-*`, correlator truy vấn mỗi 60 giây, ghi `siem-correlated-*`, dashboard hiển thị.

  **Giải thích:**
  > Đây là bài tập quan trọng nhất của tầng. Bạn cần vẽ được trên giấy đường đi của một dòng `AUTH result=FAILED` qua các chặng sau.
  >
  > - Sinh log: trên container erp01, script `app-logger.py` ghi dòng log vào `/var/log/erpapp/app.log`.
  > - Thu và gửi: agent erp01 đọc tệp này (khối `<localfile>`), gửi về manager qua cổng 1514/tcp, có mã hoá.
  > - Nhận: tiến trình `wazuh-remoted` trong manager nhận sự kiện và đưa vào hàng đợi.
  > - Phân tích: `wazuh-analysisd` tách phần đầu syslog (giờ, tên máy, tên chương trình `erpapp`). Decoder `erpapp-auth` bóc ra `status`, `dstuser`, `srcip`, `erp.reason`, `url`. Luật gốc 100100 khớp, rồi luật con 100111 (level 5) khớp vì `status` là `FAILED`.
  > - Ghi đĩa: level 5 không thấp hơn `log_alert_level` 3, nên alert được ghi vào `alerts.json`.
  > - Đẩy sang Indexer: Filebeat trong container manager đọc `alerts.json` và ghi vào `wazuh-alerts-*`.
  > - Tương quan: cứ 60 giây correlator truy vấn `wazuh-alerts-*` trong cửa sổ của từng luật YAML. Đủ điều kiện thì nó ghi alert vào `siem-correlated-YYYY.MM.DD`.
  > - Hiển thị: dashboard đọc cả hai index.
  >
  > Ở bước phân tích, nếu đây là lần thất bại thứ 6 từ cùng IP lên cùng tài khoản trong 120 giây, luật 100120 sinh thêm alert level 10 và kích hoạt active response chặn IP.
  >
  > Khi có sự cố, bạn dò từ chặng đầu xuống để tìm chỗ dòng log dừng lại. Lưu ý: Chương 0 của `docs/giao-trinh-hieu-he-thong.md` mô tả log ERP đi qua syslog 514/udp. Theo mục 2.3.3 của báo cáo, log nền ERP hiện đi qua agent như trên.


### Tự kiểm tra

- [ ] Indexer tắt thì lớp nào còn chạy, lớp nào dừng? *(Gợi ý: Xem lớp nào phải đọc dữ liệu từ Indexer (Hình 2.1).)*

  <details><summary>Trả lời mẫu</summary>

  > Indexer tắt thì lớp 1 và lớp 2 vẫn chạy, lớp 3 dừng. Lý do nằm ở chỗ mỗi lớp lấy dữ liệu từ đâu (Hình 2.1).
  >
  > Lớp 1 và lớp 2 chạy trong `wazuh-analysisd` của manager. Manager nhận log, decode, so luật, ghi `alerts.json` mà không cần Indexer. Active response cũng do manager kích hoạt, nên luật 100120 và 100220 vẫn chặn được IP.
  >
  > Lớp 3 thì phụ thuộc hoàn toàn vào Indexer. Correlator đọc alert từ `wazuh-alerts-*` và ghi kết quả vào `siem-correlated-*`, cả hai đều trên Indexer. Khi Indexer không trả lời, mỗi luật YAML ghi lỗi vào log rồi trả về rỗng, và vòng quét lặp lại sau 60 giây. Dashboard cũng trống vì nó đọc từ Indexer.
  >
  > Alert lớp 1–2 vẫn nằm trên đĩa manager trong `alerts.json`. Việc Filebeat gửi bù phần còn thiếu khi Indexer chạy lại thì chưa kiểm chứng trong dự án. Đây chính là ý nghĩa của việc tách miền lỗi: hỏng một phần không kéo cả hệ thống dừng theo (mục 2.1, 2.2).

  </details>

- [ ] Vì sao syslog UDP kém an toàn hơn agent, và dự án giảm rủi ro đó thế nào? *(Gợi ý: Mục 2.3.2.)*

  <details><summary>Trả lời mẫu</summary>

  > Syslog UDP kém an toàn vì nó không xác thực và không mã hoá. Ai gửi gói UDP tới cổng 514 cũng được manager nhận, miễn IP nguồn nằm trong `allowed-ips`. IP nguồn của gói UDP lại giả mạo được, vì UDP không có bước bắt tay. Nội dung đi dạng văn bản thường, ai nghe trên đường truyền cũng đọc được.
  >
  > Agent an toàn hơn. Agent phải đăng ký với manager qua cổng 1515 (authd), trên VPS có mật khẩu đăng ký. Sau đó sự kiện đi qua cổng 1514/tcp có mã hoá.
  >
  > Dự án giảm rủi ro bằng ba cách. Thứ nhất, `allowed-ips` chỉ cho ba dải mạng riêng, và báo cáo khuyến nghị thu hẹp về đúng dải LAN khi triển khai thật. Thứ hai, đặt máy chủ SIEM trong vùng mạng quản trị. Thứ ba, trên VPS, `docker-compose.vps.yml` bind 514/udp vào `127.0.0.1`, nên chỉ chính VPS gửi được syslog. Đây là giới hạn cố hữu của giao thức, chỉ giảm được rủi ro, không loại bỏ được (mục 2.3.2, Bảng 3.5).

  </details>


---

## Tầng 4. Lớp 2: decoder, luật tự viết, active response

*Mục 2.4, 2.5 và Phụ lục B.*

Tầng này đi vào phần tự viết nhiều nhất của đồ án: lớp 2. Lớp 2 gồm decoder, tức bộ bóc tách một dòng log chữ thành các trường có tên, và luật, tức các điều kiện trên những trường đó để sinh alert. Đi kèm là active response, cơ chế tự chặn IP khi một số luật khớp.

Hội đồng hay hỏi kỹ phần này, vì mỗi luật đều có lý do đứng sau, và nhiều lý do đến từ lỗi thật trong Bảng 3.4. Tệp cần đọc là `custom/decoders/local_decoder.xml`, `custom/rules/local_rules.xml` và khối `<active-response>` trong `ossec.conf`.

Đọc xong, bạn phải tự bóc tay được một dòng log ERP, nói được ID, level và điều kiện của 25 luật, giải thích được vì sao 100101 để level 1 và 100200 để level 2, và kể lại được câu chuyện sửa active response ngày 22/11/2026.

**Đọc gì:**

- Báo cáo mục 2.4, 2.5, Phụ lục B
- `custom/decoders/local_decoder.xml` (59 dòng, đọc hết)
- `custom/rules/local_rules.xml` (363 dòng, đọc từng luật)
- `docs/hai-tang-rule.md`

### Decoder

- [ ] Một decoder cha `erpapp` (khớp `program_name ^erpapp$`) và bốn decoder con `erpapp-auth`, `erpapp-export`, `erpapp-perm`, `erpapp-txn`.

  **Giải thích:**
  > Decoder là bộ bóc tách: nó nhận một dòng log chữ và cắt ra các trường có tên, như tên tài khoản hay IP. Tệp `custom/decoders/local_decoder.xml` có năm decoder, xếp theo quan hệ cha con.
  >
  > Decoder cha `erpapp` chỉ có một điều kiện `<program_name>^erpapp$</program_name>`. `program_name` là tên chương trình trong phần đầu dòng syslog, ví dụ chữ `erpapp` trong `erp01 erpapp: AUTH ...`. Wazuh tách phần đầu này ở bước pre-decoding, trước khi decoder tự viết được gọi. Dấu `^` và `$` neo đầu và cuối, nên chỉ đúng tên `erpapp` mới khớp.
  >
  > Bốn decoder con ứng với bốn loại sự kiện (Bảng 2.3):
  > - `erpapp-auth`: đăng nhập.
  > - `erpapp-export`: xuất dữ liệu.
  > - `erpapp-perm`: thay đổi quyền.
  > - `erpapp-txn`: giao dịch, cụ thể là sửa giá đơn hàng.
  >
  > Decoder cha giống người gác cổng chỉ hỏi "có phải log của ERP không". Decoder con phân loại tiếp theo loại sự kiện rồi mới bóc trường. Luật gốc 100100 dùng `<decoded_as>erpapp</decoded_as>`, nên mọi dòng qua được decoder cha đều tới luật này, kể cả khi decoder con không bóc được gì.

- [ ] Mỗi decoder con bắt buộc có `<prematch>`; thiếu thì chỉ decoder con đầu tiên chạy (lỗi 3, Bảng 3.4).

  **Giải thích:**
  > `<prematch>` là điều kiện nhận diện nhanh của decoder con. Nó kiểm tra phần đầu thông điệp trước khi chạy regex đầy đủ. Trong dự án, bốn decoder con có `<prematch>` lần lượt là `^AUTH `, `^EXPORT `, `^PERM `, `^TXN `. Chú ý có một dấu cách sau mỗi từ.
  >
  > Theo mục 2.4, `wazuh-analysisd` dựa vào `<prematch>` để chọn đúng nhánh con. Nếu các decoder con thiếu `<prematch>`, chỉ decoder con đầu tiên hoạt động. Đây là lỗi 3 trong Bảng 3.4. Cách sửa là thêm `<prematch>` cho từng decoder con.
  >
  > So sánh đời thường: bốn quầy trong cùng một sảnh, mỗi quầy treo biển ghi loại giấy tờ mình nhận. Thiếu biển thì mọi người dồn vào quầy đầu tiên.
  >
  > Điều dễ nhầm: kiểu lỗi này không làm manager dừng. Các loại sự kiện còn lại chỉ đơn giản là không được bóc trường, và luật phía sau im lặng (mục 1.5.2). Vì vậy dự án kiểm chứng từng decoder bằng `wazuh-logtest` với log mẫu đã biết trước kết quả (mục 3.6).

- [ ] `offset="after_parent"`: so khớp phần còn lại sau phần decoder cha đã khớp.

  **Giải thích:**
  > `offset="after_parent"` là thuộc tính báo cho decoder con biết phải so khớp từ đâu. Giá trị `after_parent` nghĩa là bỏ qua phần decoder cha đã khớp, chỉ xét phần còn lại của thông điệp.
  >
  > Trong dự án, cả `<prematch>` và `<regex>` của bốn decoder con đều có `offset="after_parent"`. Decoder cha `erpapp` khớp theo `program_name`, nên phần còn lại là thông điệp sau tên chương trình, bắt đầu bằng `AUTH`, `EXPORT`, `PERM` hoặc `TXN`. Nhờ vậy biểu thức neo được `^AUTH ` ở đầu, và regex không phải viết lại phần giờ, tên máy, tên chương trình.
  >
  > Ví dụ với dòng `Aug 25 13:40:12 erp01 erpapp: AUTH result=FAILED user=nvhung ...`, phần decoder con nhìn thấy bắt đầu từ `AUTH result=FAILED`.
  >
  > Giống đọc một lá thư: người gác cổng đã đọc phong bì, người phân loại chỉ cần đọc phần thư bên trong.
  >
  > Ranh giới chính xác của phần "đã khớp" khi decoder cha dùng `program_name` là hành vi nội bộ của Wazuh, chưa kiểm chứng trong dự án. Bằng chứng gián tiếp: các ca `wazuh-logtest` trong `scripts/test_rules.sh` bóc đúng trường với `^AUTH ` neo đầu.

- [ ] `<regex>` có các nhóm `( )`; `<order>` đặt tên từng nhóm theo thứ tự, ví dụ `status, dstuser, srcip, erp.reason, url`.

  **Giải thích:**
  > `<regex>` là biểu thức chính quy, tức một mẫu chữ mô tả hình dạng dòng log. Mỗi cặp ngoặc `( )` là một nhóm bắt: phần chữ khớp trong ngoặc được lấy ra. `<order>` đặt tên cho các nhóm theo đúng thứ tự xuất hiện.
  >
  > Ví dụ decoder `erpapp-auth` có regex `^AUTH result=(\w+) user=(\S+) srcip=(\S+) reason=(\S+) path=(\S+)` và `<order>status, dstuser, srcip, erp.reason, url</order>`. Nhóm 1 thành `status`, nhóm 2 thành `dstuser`, cứ thế tới nhóm 5 là `url`. Ký hiệu `\w+` là một chuỗi ký tự chữ và số, `\S+` là một chuỗi không có dấu cách, `\d+` là một chuỗi chữ số.
  >
  > Có hai loại tên trường (mục 1.5.4). Trường tĩnh như `status`, `srcip`, `dstuser`, `srcuser`, `url` là tên Wazuh định sẵn, trong luật gọi bằng thẻ riêng như `<status>`. Trường động là tên tự đặt, gọi bằng `<field name="...">`. Dự án đặt tiền tố `erp.` cho mọi trường nghiệp vụ để chắc chắn chúng là trường động; trên Indexer chúng nằm ở `data.erp.*`. Gọi trường tĩnh bằng `<field name>` sẽ ra lỗi `Field '...' is static` (lỗi 10).
  >
  > Chỗ dễ nhầm: ở `erpapp-perm`, `target=` gán vào `dstuser`, còn `user=` gán vào `srcuser`. Người thực hiện là `srcuser`, người được cấp quyền là `dstuser`. `erpapp-txn` cũng gán `user=` vào `srcuser`. Ở AUTH và EXPORT thì `user=` lại là `dstuser`.

- [ ] Tự bóc tay được một dòng AUTH ra các trường.

  **Giải thích:**
  > Bóc tay là tự làm thay decoder trên giấy, để chứng tỏ bạn hiểu từng bước. Lấy dòng mẫu ở đầu tệp `local_decoder.xml`:
  >
  > `Aug 25 13:40:12 erp01 erpapp: AUTH result=FAILED user=nvhung srcip=192.168.10.24 reason=bad_password path=/api/login`
  >
  > - Pre-decoding: thời gian `Aug 25 13:40:12`, tên máy `erp01`, `program_name` là `erpapp`.
  > - Decoder cha `erpapp` khớp vì `program_name` đúng bằng `erpapp`.
  > - Decoder con `erpapp-auth` khớp vì phần còn lại bắt đầu bằng `AUTH `. Regex bóc ra `status` = `FAILED`, `dstuser` = `nvhung`, `srcip` = `192.168.10.24`, `erp.reason` = `bad_password`, `url` = `/api/login`.
  > - Luật: 100100 khớp vì sự kiện được decode bởi `erpapp`, rồi 100111 (level 5) khớp vì `status` khớp `^FAILED$`.
  >
  > Trên Indexer, các trường nằm dưới `data`: `data.status`, `data.dstuser`, `data.srcip`, `data.erp.reason`, `data.url`. Luật YAML của correlator gọi đúng các đường dẫn này.
  >
  > Để tự kiểm tra, đưa dòng này vào `wazuh-logtest` theo lệnh ở mục 3.6 rồi so với kết quả bạn bóc tay. Nên thử thêm một dòng hỏng, ví dụ bỏ phần `path=`. Khi đó regex trượt, không trường nào được bóc, và dòng rơi xuống luật 100101.


### Từng luật (ID và level lấy từ tệp thật)

- [ ] **100100** (level 0): luật gốc erpapp, không sinh alert.

  **Giải thích:**
  > Luật gốc là luật đứng đầu một nhánh để các luật khác bám vào bằng `<if_sid>`. Luật 100100 có level 0 và chỉ một điều kiện `<decoded_as>erpapp</decoded_as>`: mọi sự kiện đã đi qua decoder cha `erpapp` đều khớp.
  >
  > Level là mức nghiêm trọng từ 0 đến 15. Level 0 không sinh alert. Thêm vào đó, `ossec.conf` đặt `<log_alert_level>3</log_alert_level>`, nên sự kiện dưới level 3 cũng không được ghi thành alert.
  >
  > Trong dự án, phần lớn luật ERP có `<if_sid>100100</if_sid>`: 100101, 100103 – 100106, 100110, 100111, 100130, 100140, 100150. Các luật còn lại bám gián tiếp, ví dụ 100122 bám 100110, 100131 bám 100130.
  >
  > Giống thân cây: tự nó không ra quả, nhưng mọi cành đều mọc từ nó.
  >
  > Điều dễ nhầm: một dòng log chỉ khớp 100100 mà không khớp luật con nào sẽ dừng ở level 0 và không để lại dấu vết. Đây là lý do dự án viết thêm chuỗi luật 100101 – 100106 để bắt dòng log hỏng (mục 2.5.3).

- [ ] **100103 – 100106** (level 2): dòng đã decode, không bất thường; mỗi loại log một luật.

  **Giải thích:**
  > Bốn luật 100103, 100104, 100105, 100106 cùng level 2, mỗi luật ứng với một loại log: AUTH, EXPORT, PERM, TXN. Chúng bắt những dòng đã decode tốt nhưng không có gì bất thường, ví dụ xuất module `product` không nhạy cảm, hoặc thay đổi quyền không phải cấp quyền. Một ví dụ khác: `result=NOTOK` ra 100103 (Bảng 3.3).
  >
  > Mỗi luật có ba điều kiện: `<if_sid>100100</if_sid>`, một `<match>` tìm từ khoá như `AUTH `, và một `<field>` kiểm tra một trường động có mặt. Cụ thể: 100103 kiểm `erp.reason`, 100104 kiểm `erp.module`, 100105 kiểm `erp.role`, 100106 kiểm `erp.order`. Mẫu `\.+` nghĩa là "có ít nhất một ký tự bất kỳ", tức trường đó tồn tại.
  >
  > Vì sao cần: luật bắt dòng hỏng 100101 có level 1 và được thử sau cùng. Thiếu bốn luật này, một dòng decode tốt nhưng không khớp luật nghiệp vụ nào sẽ rơi xuống 100101 và bị coi là hỏng. Chú thích trong `local_rules.xml` ghi lại hậu quả đã đo: chạy `benign_traffic.py` 1 phút đã đủ 5 dòng trong 300 giây để 100102 báo sai trên lưu lượng lành tính.
  >
  > Level 2 thấp hơn `log_alert_level` 3, nên các luật này không ghi alert và không gây nhiễu.

- [ ] **100101** (level 1): dòng erpapp không decode được. Level phải thấp hơn 100110 vì luật anh em được thử theo level giảm dần.

  **Giải thích:**
  > Luật 100101 bắt dòng log ERP không decode được. Điều kiện: `<if_sid>100100</if_sid>` và `<match>AUTH |EXPORT |PERM |TXN </match>`, tức dòng có một trong bốn từ khoá đã biết. Level 1, nhóm `decoder_error`.
  >
  > Mấu chốt nằm ở thứ tự thử. Luật anh em là các luật cùng cha, ở đây cùng bám 100100. Theo mục 2.5.3, `wazuh-analysisd` thử các luật anh em theo level giảm dần, không theo thứ tự trong tệp. Vì 100101 có level 1, thấp nhất, nó chỉ được thử khi một dòng đã trượt mọi luật nghiệp vụ (level 3 tới 12) và cả bốn luật level 2 kiểm trường có mặt. Dòng còn tới được đây là dòng thật sự không bóc được trường nào.
  >
  > Nếu đặt level cao hơn 100110, ví dụ level 5, 100101 sẽ được thử trước và nuốt cả log đăng nhập hợp lệ, vì mọi dòng đăng nhập đều chứa `AUTH `. Đây là lỗi 9 trong Bảng 3.4.
  >
  > Dự án đã thử cách bắt trường vắng mặt bằng `negate="yes"` nhưng không dùng được. Theo chú thích trong tệp luật, ở Wazuh 4.9.2 trường không tồn tại thì luật không khớp dù có negate.
  >
  > Lưu ý: dòng ERP có từ khoá ngoài bốn từ trên sẽ không khớp 100101 và dừng im lặng ở 100100.

- [ ] **100102** (level 7): 5 lần 100101 trong 300 giây, báo định dạng log đã đổi (chống mất phát hiện mà không ai biết).

  **Giải thích:**
  > Luật 100102 là chuông báo decoder hỏng. Level 7, `frequency="5"`, `timeframe="300"`, `<if_matched_sid>100101</if_matched_sid>`. Nghĩa là khi luật 100101 đã khớp 5 lần trong 300 giây, Wazuh sinh một alert level 7 với mô tả "format log da doi, decoder dang mu".
  >
  > `if_matched_sid` đi cùng `frequency` và `timeframe` là cơ chế đếm tần suất của Wazuh: đếm số lần một luật khác đã khớp trong một cửa sổ thời gian.
  >
  > Vì sao cần: 100101 có level 1, dưới `log_alert_level` 3, nên từng dòng hỏng không thành alert. Nếu dừng ở đó, khi ứng dụng đổi định dạng log, mọi luật ERP im lặng và dashboard trông như một ngày yên bình. Mục 2.5.3 gọi đây là rủi ro lớn nhất của decoder tự viết, vì "không có tấn công" và "mất khả năng phát hiện" trông giống hệt nhau.
  >
  > Về ngưỡng 5 trong 300 giây: chú thích trong tệp ghi rằng đổi định dạng làm hỏng cả một loại sự kiện, nên lỗi đến theo cụm. Ngưỡng này đủ nhạy mà không báo vì vài dòng lẻ.
  >
  > Điểm kỹ thuật: sự kiện level 1 vẫn được lưu để đếm. Theo lỗi 4 trong Bảng 3.4, chỉ sự kiện level 0 mới không được lưu.

- [ ] **100110** (level 3) đăng nhập thành công, neo `^OK$`; **100111** (level 5) thất bại, neo `^FAILED$` (lỗi 6: NOTOK từng bị coi là OK).

  **Giải thích:**
  > Hai luật cơ bản của đăng nhập, cùng bám `<if_sid>100100</if_sid>`:
  > - 100110, level 3: đăng nhập thành công, điều kiện `<status>^OK$</status>`.
  > - 100111, level 5: đăng nhập thất bại, điều kiện `<status>^FAILED$</status>`.
  >
  > `status` là trường tĩnh, lấy từ `result=` của dòng AUTH, nên luật gọi bằng thẻ `<status>`. Dấu `^` neo đầu chuỗi, `$` neo cuối chuỗi. Neo cả hai nghĩa là giá trị phải đúng bằng `OK`, không thêm không bớt.
  >
  > Neo là bắt buộc. Không neo thì Wazuh so khớp chuỗi con, nên `NOTOK` hay `TOKEN_EXPIRED` cũng chứa `OK` và bị coi là đăng nhập thành công. Đây là lỗi 6 trong Bảng 3.4. Hậu quả nặng nhất nằm ở lớp 3: các luật tương quan như `brute_force_then_success` lấy đăng nhập thành công làm một chặng, nên một tài khoản bị khoá lại bị báo là đã bị chiếm.
  >
  > Sau khi sửa, `result=NOTOK` ra 100103 (AUTH đã decode, không bất thường), không ra 100110. `scripts/test_rules.sh` giữ ca này làm kiểm thử hồi quy (Bảng 3.3).
  >
  > 100110 có level 3, đúng bằng `log_alert_level`, nên mỗi lần đăng nhập thành công đều thành alert. Trên log nền đúng giờ 23–25/11/2026, có 138–178 alert 100110 mỗi ngày (mục 4.7).

- [ ] **100120** (level 10) dò mật khẩu: 6 lần 100111 trong 120 giây, `same_source_ip` + `same_user`; có active response.

  **Giải thích:**
  > Luật 100120 phát hiện dò mật khẩu (brute force), tức thử liên tục nhiều mật khẩu trên một tài khoản. Level 10, `frequency="6"`, `timeframe="120"`, `<if_matched_sid>100111</if_matched_sid>`, thêm `<same_source_ip />` và `<same_user />`. Nghĩa là 6 lần đăng nhập thất bại trong 120 giây, cùng một IP nguồn và cùng một tài khoản. Gắn mã MITRE `T1110`.
  >
  > `<same_user />` là chỗ hội đồng dễ hỏi. 100120 và 100121 cùng đếm trên 100111. Khi chưa có `same_user`, 100120 chiếm hết sự kiện và 100121 không kích hoạt (lỗi 5). Thêm `same_user` tách hai ý nghĩa rõ ràng: dò mật khẩu là nhiều lần trên cùng một tài khoản, rải mật khẩu là trên nhiều tài khoản khác nhau.
  >
  > 100120 có active response. Khối `<active-response>` đầu tiên trong `ossec.conf` gọi `firewall-drop` với `location local` và `timeout 600`. Vậy khi luật khớp, chính máy sinh log (erp01) chặn IP nguồn trong 600 giây.
  >
  > Kiểm chứng ngày 22/11/2026: 8 lần đăng nhập thất bại từ 172.19.0.9 qua agent erp01 làm 100120 khớp lúc 23:45:35, và erp01 thêm luật `-A INPUT -s 172.19.0.9/32 -j DROP` (mục 2.5.4).

- [ ] **100121** (level 10) rải mật khẩu: 8 lần trong 300 giây, `same_source_ip` + `different_field dstuser`.

  **Giải thích:**
  > Luật 100121 phát hiện rải mật khẩu (password spraying): một IP thử mật khẩu trên nhiều tài khoản, mỗi tài khoản ít lần để tránh bị khoá. Level 10, `frequency="8"`, `timeframe="300"`, `<if_matched_sid>100111</if_matched_sid>`, `<same_source_ip />` và `<different_field>dstuser</different_field>`. Nghĩa là 8 lần thất bại trong 300 giây từ cùng một IP, trên các tài khoản khác nhau. Gắn mã MITRE `T1110.003`.
  >
  > `different_field` yêu cầu giá trị của trường được nêu phải khác nhau giữa các sự kiện được đếm. Wazuh so "khác nhau" chính xác theo cách nào (mọi cặp, hay chỉ so với sự kiện hiện tại) thì chưa kiểm chứng trong dự án.
  >
  > Hai lỗi gắn với luật này trong Bảng 3.4:
  > - Lỗi 11: viết `different_dstuser` thì Wazuh 4.9 báo `Invalid option`, vì phiên bản này không có tuỳ chọn đó.
  > - Lỗi 5: luật không kích hoạt vì 100120 chiếm hết sự kiện 100111. Cách sửa là thêm `<same_user />` cho 100120.
  >
  > So với 100120, luật này có cửa sổ dài hơn (300 so với 120 giây) và ngưỡng cao hơn (8 so với 6). Luật này không có active response: `ossec.conf` chỉ gắn `firewall-drop` cho 100120 và 100220.

- [ ] **100122 / 100123** (level 6): đăng nhập ngoài giờ ngày thường / cuối tuần. `<time>10:30 - 00:30</time>` là giờ UTC, tức 17:30 – 07:30 giờ Việt Nam (lỗi 8, từng sinh 469 alert sai). Khi luật con khớp, alert mang ID con chứ không mang 100110.

  **Giải thích:**
  > Hai luật bắt đăng nhập thành công ngoài giờ làm việc, cùng level 6, cùng bám `<if_sid>100110</if_sid>`, gắn mã MITRE `T1078`:
  > - 100122: `<weekday>weekdays</weekday>` và `<time>10:30 - 00:30</time>`.
  > - 100123: `<weekday>weekends</weekday>`, cả ngày.
  >
  > Giờ làm việc quy ước là thứ Hai tới thứ Sáu, 07:30 tới 17:30 giờ Việt Nam. Điểm mấu chốt: `<time>` và `<weekday>` so theo giờ UTC tại thời điểm manager xử lý sự kiện, không đọc giờ ghi trong dòng log. Đặt `TZ: Asia/Ho_Chi_Minh` trong compose cũng không đổi được điều này. Vì vậy phải trừ 7 giờ: 07:30 – 17:30 giờ Việt Nam là 00:30 – 10:30 UTC. Khung ngoài giờ ghi là `10:30 - 00:30`, tức 17:30 tới 07:30 sáng hôm sau giờ Việt Nam.
  >
  > Trước khi sửa, khung giờ viết theo giờ Việt Nam nhưng bị hiểu là UTC, sinh 469 alert sai rơi vào giờ hành chính (lỗi 8).
  >
  > Ranh giới ngày UTC lệch 7 giờ so với Việt Nam, nên nhãn "ngày thường / cuối tuần" chỉ gần đúng. Ví dụ 00:00 – 07:00 sáng thứ Hai giờ Việt Nam vẫn là Chủ nhật UTC, nên ra 100123. Vì thế hai luật dùng chung một mô tả.
  >
  > Khi luật con khớp, Wazuh chỉ ghi alert của luật con. Một lần đăng nhập ngoài giờ mang ID 100122 hoặc 100123, không kèm alert 100110. Chi tiết này gây 3 FN (ca tấn công bị bỏ sót) ở lần đo Recall ngày Chủ nhật. Từ 20/11/2026, các luật tương quan đã nhận cả 100110, 100122, 100123 (mục 2.6.7, 4.3).

- [ ] **100130** (level 5) xuất module nhạy cảm; **100131** (level 10) xuất từ 10.000 dòng, dùng `type="pcre2"` `^[1-9][0-9]{4,}$` vì `os_regex` không hiểu `[1-9]` (lỗi 7, `rows=00012`).

  **Giải thích:**
  > Hai luật về xuất dữ liệu:
  > - 100130, level 5: `<if_sid>100100</if_sid>` và `erp.module` khớp `^customer$|^employee$|^payroll$`. Xuất dữ liệu từ module nhạy cảm: khách hàng, nhân viên, bảng lương.
  > - 100131, level 10: `<if_sid>100130</if_sid>` và `<field name="erp.rows" type="pcre2">^[1-9][0-9]{4,}$</field>`. Xuất hàng loạt từ 10.000 dòng. Gắn mã MITRE `T1567`.
  >
  > Biểu thức `^[1-9][0-9]{4,}$` nghĩa là chữ số đầu khác 0, sau đó ít nhất 4 chữ số nữa. Đó là một số từ 10.000 trở lên, không có số 0 đứng đầu.
  >
  > Lỗi 7 trong Bảng 3.4: regex cũ chỉ đếm số chữ số, nên `rows=00012` (12 dòng, ứng dụng thêm số 0 đằng trước) bị báo xuất hàng loạt. Muốn dùng `[1-9]` phải ghi `type="pcre2"`. PCRE2 là bộ regex đầy đủ. `os_regex` là bộ regex mặc định đơn giản của Wazuh và không hiểu lớp ký tự `[1-9]`. Theo chú thích trong tệp luật, viết `[1-9]` bằng `os_regex` thì luật nạp không báo lỗi nhưng không khớp dòng nào. Kiểm chứng bằng `wazuh-logtest`: `rows=00012` và `rows=9999` ra 100130, `rows=10000` ra 100131.
  >
  > Dễ nhầm: 100131 là con của 100130, nên chỉ module nhạy cảm mới được xét số dòng. Xuất 50.000 dòng module `product` chỉ ra 100104 (level 2), không thành alert.

- [ ] **100140 / 100141** (level 8 / 12) cấp quyền / cấp quyền admin; **100150** (level 7) sửa giá đơn hàng.

  **Giải thích:**
  > Ba luật về quyền và gian lận, cùng đọc trường `erp.action` hoặc `erp.role`:
  > - 100140, level 8: `<if_sid>100100</if_sid>` và `erp.action` khớp `^grant$`. Cấp quyền bất kỳ trong ứng dụng. Mã MITRE `T1078`.
  > - 100141, level 12: `<if_sid>100140</if_sid>` và `erp.role` khớp `^admin$|^superadmin$`. Cấp quyền quản trị, level cao nhất trong các luật ERP. Mã MITRE `T1078` và `T1098`.
  > - 100150, level 7: `<if_sid>100100</if_sid>` và `erp.action` khớp `^update_price$`. Sửa giá đơn hàng, dấu hiệu gian lận nghiệp vụ. Mã MITRE `T1565.001`.
  >
  > MITRE ATT&CK là bộ mã chuẩn đặt tên cho các kỹ thuật tấn công. Chú thích trong tệp ghi rằng luật con không kế thừa thẻ `<mitre>` của luật cha, nên 100141 phải khai lại `T1078`.
  >
  > Đọc tên người cho đúng: ở dòng PERM, `user=` là người thực hiện và được gán vào `srcuser`, còn `target=` là người được cấp quyền và gán vào `dstuser`. Mô tả của 100141 là "CAP QUYEN ADMIN cho $(dstuser) boi $(srcuser)". Dòng TXN cũng gán `user=` vào `srcuser`.
  >
  > Ví dụ: dòng mẫu `PERM action=grant role=admin target=ketoan1 user=nvhung ...` ra 100141. Khi luật con khớp, alert mang ID của luật con, nên không có alert 100140 riêng cho dòng này.

- [ ] **100200** (level 2) luật gốc firewall. Không được để level 0 vì sự kiện level 0 không được lưu để đếm (lỗi 4).

  **Giải thích:**
  > Luật 100200 là luật gốc cho sự kiện firewall gửi qua syslog. Điều kiện duy nhất là `<if_sid>4100</if_sid>`, tức bám vào luật có sẵn 4100 của Wazuh cho log firewall, dùng decoder có sẵn. Level 2.
  >
  > Chỗ quan trọng là level. Theo lỗi 4 trong Bảng 3.4, `wazuh-analysisd` không lưu sự kiện của luật level 0 vào danh sách dùng để đếm tần suất. Luật quét cổng 100220 lại đếm bằng `<if_matched_sid>100200</if_matched_sid>`. Khi 100200 để level 0, 100220 không có gì để đếm nên không kích hoạt.
  >
  > Level 2 giải quyết cả hai phía. Sự kiện được lưu để đếm. Đồng thời level 2 thấp hơn `log_alert_level` 3, nên mỗi gói bị chặn không thành một alert và không làm đầy Indexer.
  >
  > So sánh với nhánh ERP: 100100 vẫn để level 0 được, vì không luật nào đếm trực tiếp trên 100100. 100120 và 100121 đếm trên 100111 (level 5), 100102 đếm trên 100101 (level 1).
  >
  > Hội đồng có thể hỏi về khác biệt giữa level 0 và level 2 khi cả hai đều không ra alert. Câu trả lời: sự kiện level 0 không được đếm, sự kiện level 1 và 2 thì được đếm.

- [ ] **100220** (level 10) quét cổng: 15 sự kiện firewall (khớp 100200) trong 60 giây, `same_source_ip`; có active response. Luật đếm mọi dòng log firewall, không lọc riêng DROP; log thử của dự án đều là `IPTABLES-DROP`.

  **Giải thích:**
  > Luật 100220 phát hiện quét cổng, tức một máy dò lần lượt nhiều cổng để tìm dịch vụ đang mở. Level 10, `frequency="15"`, `timeframe="60"`, `<if_matched_sid>100200</if_matched_sid>`, `<same_source_ip />`. Nghĩa là 15 sự kiện firewall trong 60 giây từ cùng một IP nguồn. Gắn mã MITRE `T1046`. Bản thân luật không lọc theo hành động chặn; trong dự án, log thử do `simulate_attack.py` sinh là dòng `IPTABLES-DROP`, nên mọi sự kiện được đếm là gói bị chặn.
  >
  > Luật này cần 100200 ở level 2 (lỗi 4). Để 100200 về level 0 thì 100220 không kích hoạt.
  >
  > Log firewall đến manager qua syslog UDP 514, không qua agent. Vì vậy alert 100220 thuộc agent 000, chính là manager (`wazuh.manager`). Chi tiết này quyết định cấu hình active response: khối thứ hai trong `ossec.conf` gọi `firewall-drop` cho 100220 với `location all` và `timeout 600`, nghĩa là mọi agent cùng chặn IP đó. Để `local` thì lệnh chạy trong container manager và không bảo vệ máy nào.
  >
  > Kiểm chứng ngày 22/11/2026: quét từ 203.0.113.111, luật 100220 khớp lúc 23:45:50. Cả erp01, fs01, pc01 đều có luật `DROP` cho IP này, và lệnh tự gỡ lúc 23:55:51 (`data/results/active-response-2026-11-22.txt`).

- [ ] **100300** (level 0) tắt alert rootcheck 510 giả trên `/bin/diff`, `/usr/bin/diff`: 438 alert giả trong đợt chạy dài, và là phần chính của khoảng 12 alert mỗi ngày cuối tuần.

  **Giải thích:**
  > Luật 100300 là luật tinh chỉnh, dùng để tắt một cảnh báo giả của luật có sẵn. Rootcheck là module của Wazuh quét định kỳ (cấu hình 43200 giây) để tìm rootkit và tệp hệ thống bị thay bằng bản có mã độc, gọi là trojan. Luật có sẵn 510 báo kết quả rootcheck ở level 7.
  >
  > Trên image `ubuntu:22.04` của các endpoint, hai tệp `/bin/diff` và `/usr/bin/diff` chứa chuỗi `/dev/full`. Chuỗi này khớp chữ ký trojan chung của rootcheck, nên luật 510 báo lặp lại mỗi lần quét trên cả 3 endpoint: 438 alert mức 7 trong 30 ngày.
  >
  > Luật 100300 bám `<if_sid>510</if_sid>`, dùng `<match>` đúng hai câu `Trojaned version of file '/bin/diff' detected` và câu tương tự cho `/usr/bin/diff`, rồi đặt level 0. Chỉ hai tệp này bị bỏ qua; trojan trên tệp khác vẫn báo 510.
  >
  > Theo mục 4.7, khoảng 12 alert mỗi ngày cuối tuần trong đợt đo 30,6 ngày chủ yếu là cảnh báo 510 giả này. Sau khi có 100300, hai ngày cuối tuần 28–29/11 không có alert lớp 1–2 nào.
  >
  > Hội đồng có thể hỏi vì sao không tắt hẳn rootcheck. Lý do là để giữ khả năng phát hiện trojan thật, chỉ hạ đúng hai trường hợp đã xác minh là giả. Cách tinh chỉnh hẹp này nằm trong dải riêng 1003xx.

- [ ] **100900 – 100903** nhận alert tương quan gửi ngược; mặc định chưa bật.

  **Giải thích:**
  > Bốn luật 100900 – 100903 thuộc đường quay ngược: correlator gửi alert tương quan ngược vào manager, để alert lớp 3 cũng đi qua bộ luật Wazuh.
  >
  > Cơ chế thiết kế: lớp `ManagerSink` trong `correlation/siem_correlator/sinks.py` gửi một bản JSON vào socket hàng đợi của manager, với location `siem-correlator`. Socket là một cửa giao tiếp giữa các tiến trình. Theo chú thích trong `local_rules.xml`, đó là `/var/ossec/queue/sockets/queue`.
  > - 100900, level 0: `<decoded_as>json</decoded_as>` và trường `correlation_rule` có mặt. Đây là luật gốc.
  > - 100901, level 10: `severity` là `medium`.
  > - 100902, level 12: `severity` là `high`.
  > - 100903, level 14: `severity` là `critical`.
  >
  > Đường này mặc định chưa bật. Correlator chỉ thêm `ManagerSink` khi biến môi trường `MANAGER_SOCKET` có giá trị. `docker-compose.yml` không đặt biến này và cũng không mount socket của manager vào container correlator. Hiện alert lớp 3 chỉ nằm ở `siem-correlated-*`.
  >
  > Hệ quả, theo phần Hạn chế của báo cáo: alert tương quan chưa kích hoạt được active response hay email. Muốn bật cần mount socket manager, đặt `MANAGER_SOCKET`, và loại trừ vòng lặp với luật tương quan `noisy_agent_high_severity`.

- [ ] Dải ID: 1001xx ERP, 1002xx thiết bị mạng, 1003xx tinh chỉnh luật có sẵn, 1009xx đường quay ngược. Tổng 25 luật.

  **Giải thích:**
  > Mỗi luật Wazuh cần một ID duy nhất. Chú thích đầu `local_rules.xml` ghi dải 100000 – 100999 dành cho luật tự viết, để không trùng luật có sẵn. Dự án chia tiếp thành từng dải trăm theo nguồn (Bảng 2.4):
  > - 100100 – 100199: ứng dụng ERP nội bộ. 18 luật: 100100 – 100106, 100110, 100111, 100120 – 100123, 100130, 100131, 100140, 100141, 100150.
  > - 100200 – 100299: thiết bị mạng gửi syslog. 2 luật: 100200, 100220.
  > - 100300 – 100399: tinh chỉnh luật có sẵn của Wazuh. 1 luật: 100300.
  > - 100900 – 100999: đường quay ngược từ correlator. 4 luật: 100900 – 100903.
  >
  > Cộng lại 18 + 2 + 1 + 4 = 25 luật, khớp con số ở mục 2.5.1.
  >
  > Quy ước: thêm nguồn log mới thì cấp một dải trăm mới, không chen vào dải cũ. Nhìn ID là biết luật thuộc nguồn nào.
  >
  > Trong tệp, mỗi dải nằm trong một khối `<group>` riêng: `erpapp,local`, `ossec,rootcheck,local`, `syslog,firewall,local`, `correlation,local`.
  >
  > Mẹo nhớ theo chữ số hàng trăm: 1 là ứng dụng, 2 là mạng, 3 là chỉnh luật có sẵn, 9 là đường quay về.


### Active response (mục 2.5.4)

- [ ] `firewall-drop` chặn IP nguồn trong 600 giây rồi tự gỡ.

  **Giải thích:**
  > Active response là cơ chế Wazuh tự chạy một lệnh khi một luật khớp, không cần người can thiệp. `firewall-drop` là lệnh có sẵn của Wazuh. Trên máy Linux, nó thêm một luật vào `iptables`, bộ lọc gói của Linux, để bỏ mọi gói đến từ một IP.
  >
  > Cấu hình trong `ossec.conf`:
  > - Khối `<command>` khai báo `firewall-drop` với `timeout_allowed yes`, tức lệnh hỗ trợ tự gỡ sau một thời gian.
  > - Hai khối `<active-response>`: 100120 với `location local`, 100220 với `location all`. Cả hai đặt `timeout 600`.
  >
  > Khi luật khớp, agent ghi dòng `add` vào nhật ký active response và thêm luật `-A INPUT -s <IP>/32 -j DROP`. Sau 600 giây, agent ghi `delete` và gỡ luật. Ngày 22/11/2026, nhật ký trên erp01 ghi `add` lúc 23:45:35 và `delete` lúc 23:55:36.
  >
  > Vì sao hợp với SMB: doanh nghiệp nhỏ thường không có người trực 24/7, nên phản ứng tự động chặn ngay đợt tấn công. Email thông báo đang tắt (`email_notification no`), nên người vận hành chỉ thấy qua dashboard.
  >
  > Dễ nhầm: lệnh chặn có thời hạn. Hết 10 phút, IP đó kết nối lại được; kết quả ngày 22/11 cho thấy attacker mở lại được kết nối tới erp01 sau khi gỡ.

- [ ] Trước 22/11 lệnh chạy nhưng thất bại vì không có `iptables`, vậy mà Wazuh vẫn sinh alert 651. Alert 651 không chứng minh IP đã bị chặn.

  **Giải thích:**
  > Trước ngày 22/11/2026, active response được kích hoạt đúng nhưng không chặn được gì. Nguyên nhân: cả container manager lẫn các container endpoint đều không có `iptables`. Nhật ký active response ghi lỗi `The iptables file 'iptables' is not accessible`. Ngày 20/11/2026 có 7 lần kích hoạt, cả 7 lần đều thất bại.
  >
  > Dù vậy, Wazuh vẫn sinh alert 651 "Host Blocked by firewall-drop Active Response" cho các lần thất bại đó. Lý do: luật 651 chỉ dựa vào dòng lệnh `add` trong nhật ký active response. Dòng `add` vẫn được ghi kể cả khi lệnh chạy lỗi.
  >
  > Bài học: alert 651 không chứng minh IP đã bị chặn. Muốn chứng minh phải kiểm tra trực tiếp: xem bảng `iptables` trên endpoint có dòng `DROP` cho IP đó, và thử kết nối từ máy tấn công. Ngày 22/11, dự án kiểm chứng đúng theo cách này: erp01 có `-A INPUT -s 172.19.0.9/32 -j DROP`, và attacker không mở được kết nối tới cổng 22 của erp01.
  >
  > Đây là ví dụ đáng kể trước hội đồng: alert báo thành công nhưng việc thật chưa xảy ra. Kể chủ động chuyện này cho thấy bạn kiểm chứng bằng kết quả thật, không dừng ở alert.

- [ ] Bản sửa gồm 3 việc: cài `iptables` và cấp quyền `NET_ADMIN` (chỉ tác động trong network namespace của container); 100120 dùng `location local`, 100220 dùng `location all` vì alert quét cổng thuộc agent 000; `white_list` các IP hạ tầng để không tự chặn mình.

  **Giải thích:**
  > Bản sửa ngày 22/11/2026 gồm ba việc (mục 2.5.4).
  >
  > Thứ nhất, cho endpoint chạy được `iptables`. `docker/agents/Dockerfile` cài thêm gói `iptables`, và `docker/agents/docker-compose.yml` cấp quyền `NET_ADMIN` qua `cap_add`. `NET_ADMIN` là quyền Linux cho phép sửa cấu hình mạng. Mỗi container có network namespace riêng, tức một bộ cấu hình mạng tách biệt của riêng nó. Vì vậy quyền này chỉ cho sửa bảng lọc gói của chính container, không tác động tới firewall của VPS.
  >
  > Thứ hai, tách khối active response làm hai. 100120 dùng `location local`: lệnh chạy trên agent sinh ra alert, ở đây là erp01. 100220 dùng `location all`: lệnh chạy trên mọi agent. Lý do: log quét cổng đến từ firewall biên qua syslog, nên alert thuộc agent 000 là manager. Để `local` thì lệnh chạy trong container manager và không bảo vệ máy chủ nào.
  >
  > Thứ ba, `white_list` trong khối `<global>` của `ossec.conf` liệt kê các IP mà active response không chặn: `127.0.0.1` và `172.19.0.1` tới `172.19.0.5` (gateway Docker là nguồn syslog, correlator, indexer, manager, dashboard). Chú thích trong tệp ghi: thiếu dòng này, một alert có `srcip` là manager sẽ khiến agent tự cắt kết nối với manager trong 600 giây.
  >
  > Kết quả cùng ngày: brute force từ 172.19.0.9 chỉ bị chặn trên erp01, còn quét cổng từ 203.0.113.111 bị chặn trên cả erp01, fs01, pc01.

- [ ] Agent khởi động lại thì mọi lệnh chặn bị gỡ; lần thử đầu IP bị gỡ sau khoảng 2 phút vì lý do này.

  **Giải thích:**
  > Wazuh gỡ mọi lệnh chặn đang hiệu lực mỗi khi agent khởi động lại. Trong `ossec.log` của agent sẽ thấy dòng `Shutdown received. Deleting responses`.
  >
  > Chuyện này đã xảy ra trong lần thử đầu ngày 22/11/2026, lúc 23:42:50. Manager vừa nạp cấu hình mới, cả 3 agent khởi động lại, nên IP bị gỡ chặn chỉ sau khoảng 2 phút thay vì 600 giây. Lần thử lại lúc 23:45 mới cho kết quả đủ 10 phút (`data/results/active-response-2026-11-22.txt`).
  >
  > Vì sao quan trọng khi vận hành: mỗi lần agent khởi động lại, ví dụ khi manager đẩy cấu hình chung mới xuống, mọi IP đang bị chặn được thả ra ngay. Nếu tấn công còn đang diễn ra, IP đó kết nối lại được.
  >
  > Khi kiểm thử active response, bạn nên đợi agent ổn định sau mỗi lần đổi cấu hình rồi mới chạy kịch bản tấn công. Nếu thấy IP được gỡ sớm, việc đầu tiên là tìm dòng shutdown trong `ossec.log` của agent, trước khi nghi ngờ tham số `timeout`.

- [ ] Kết quả: 22/11 add lúc 23:45:35, delete lúc 23:55:36 (khoảng 600 giây); demo 26/11 chặn lúc 09:12:49, gỡ lúc 09:22:50.

  **Giải thích:**
  > Đây là các mốc giờ chứng minh active response chạy thật sau bản sửa, đều theo giờ Việt Nam.
  >
  > Ngày 22/11/2026 (`data/results/active-response-2026-11-22.txt`):
  > - 23:45:35: luật 100120 khớp, erp01 ghi `add` chặn 172.19.0.9.
  > - 23:45:50: luật 100220 khớp, cả 3 endpoint chặn 203.0.113.111.
  > - 23:46:28: kiểm tra, attacker không tới được erp01:22 nhưng vẫn tới được fs01:22.
  > - 23:55:36 và 23:55:51: erp01 ghi `delete` cho hai IP, khoảng 600 giây sau `add` (tệp ghi 601 giây).
  > - 23:55:58: không còn luật `DROP` nào, attacker kết nối lại được erp01.
  >
  > Buổi demo tự động ngày 26/11/2026 lặp lại kết quả: erp01 chặn 172.19.0.9 lúc 09:12:49 và tự gỡ lúc 09:22:50. Attacker không tới được erp01 nhưng vẫn tới được fs01 (`data/results/demo-2026-11-26.txt`, `data/results/deploy-log.md`).
  >
  > Ý nghĩa: hai lần chạy cách nhau 4 ngày cho cùng hành vi, gồm chặn đúng máy, chặn đủ 10 phút, rồi tự gỡ. Việc attacker vẫn tới được fs01 cho thấy `location local` chỉ chặn trên máy sinh log.
  >
  > Mẹo nhớ: cả hai lần đều là 10 phút cộng 1 giây.

- [ ] Bẫy trên VPS: manager đọc `ossec.vps.conf`, không đọc `ossec.conf`. Sửa `ossec.conf` mà không sinh lại `ossec.vps.conf` thì manager vẫn chạy cấu hình cũ.

  **Giải thích:**
  > Trên VPS, manager đọc `ossec.vps.conf` thay cho `ossec.conf`. Lớp ghi đè `docker-compose.vps.yml` mount `./config/wazuh_manager/ossec.vps.conf` vào đúng vị trí `/wazuh-config-mount/etc/ossec.conf` mà bản lab dùng cho `ossec.conf`. Lúc khởi động, script trong image chép thư mục `/wazuh-config-mount/` vào `/var/ossec`.
  >
  > `ossec.vps.conf` là bản sao của `ossec.conf`, chỉ đổi `use_password` từ `no` sang `yes` để bật mật khẩu đăng ký agent. Bước B4 của `vps-deploy.sh` sinh tệp này bằng lệnh `sed`. Tệp nằm trong `.gitignore` và không tự cập nhật.
  >
  > Bẫy: bạn sửa `ossec.conf`, ví dụ thêm khối active response, kéo mã lên VPS, khởi động lại manager, nhưng quên sinh lại `ossec.vps.conf`. Manager vẫn chạy cấu hình cũ. Ngày 22/11/2026, bản sửa active response phải sinh lại tệp này mới có hiệu lực (`data/results/deploy-log.md`).
  >
  > Cách phòng: chạy lại bước B4 sau mỗi lần `ossec.conf` thay đổi, rồi khởi động lại manager, vì cấu hình chỉ được chép vào lúc khởi động. `vps-deploy.sh` nay có bước kiểm tra `ossec.vps.conf` khớp `ossec.conf`, chỉ khác dòng `use_password`.


### Tự kiểm tra

- [ ] Một dòng `AUTH result=OK` lúc 20:00 thứ Ba ra alert ID nào? Lúc 10:00 Chủ nhật thì sao? *(Gợi ý: Bảng 2.5 và lỗi 8 ở Bảng 3.4.)*

  <details><summary>Trả lời mẫu</summary>

  > Lúc 20:00 thứ Ba, dòng `AUTH result=OK` ra alert 100122. Lúc 10:00 Chủ nhật, nó ra 100123. Cả hai trường hợp đều không có alert 100110.
  >
  > Lý do: `<time>` và `<weekday>` so theo giờ UTC tại thời điểm manager xử lý. 20:00 thứ Ba giờ Việt Nam là 13:00 thứ Ba UTC. Đó là ngày thường và nằm trong khung `10:30 - 00:30` của 100122, nên luật con 100122 (level 6) khớp. 10:00 Chủ nhật giờ Việt Nam là 03:00 Chủ nhật UTC, thuộc `weekends`, nên 100123 (level 6) khớp.
  >
  > Khi luật con khớp, Wazuh chỉ ghi alert của luật con, nên alert mang ID 100122 hoặc 100123. Vì vậy luật tương quan phải nhận cả ba ID 100110, 100122, 100123 làm "đăng nhập thành công". Trước ngày 20/11/2026 thiếu hai ID sau, nên lần đo Chủ nhật có 3 FN, tức 3 chuỗi tấn công bị bỏ sót (Bảng 2.5, lỗi 8 Bảng 3.4, mục 4.3).

  </details>

- [ ] Vì sao 100101 để level 1 mà không phải level 5? *(Gợi ý: Thứ tự Wazuh thử các luật anh em.)*

  <details><summary>Trả lời mẫu</summary>

  > 100101 để level 1 vì nó phải được thử sau cùng trong các luật anh em bám 100100. `wazuh-analysisd` thử các luật anh em theo level giảm dần, không theo thứ tự trong tệp.
  >
  > Nếu đặt level 5, 100101 được thử trước 100110 (level 3) và trước bốn luật level 2. Điều kiện của nó chỉ là dòng có chữ `AUTH `, `EXPORT `, `PERM ` hoặc `TXN `, nên nó nuốt cả log đăng nhập hợp lệ. Đây là lỗi 9 trong Bảng 3.4.
  >
  > Ở level 1, một dòng chỉ rơi xuống 100101 khi đã trượt hết luật nghiệp vụ (level 3 tới 12) và cả bốn luật 100103 – 100106 (level 2) kiểm trường có mặt. Tức là dòng đó thật sự không decode được.
  >
  > Level 1 còn có lợi ở hai phía. Nó thấp hơn `log_alert_level` 3 nên từng dòng hỏng không thành alert gây nhiễu. Nó khác level 0 nên vẫn được lưu để 100102 đếm 5 lần trong 300 giây (mục 2.5.3).

  </details>

- [ ] Ứng dụng ERP đổi định dạng log thì dashboard trông thế nào, và luật nào báo? *(Gợi ý: Mục 2.5.3.)*

  <details><summary>Trả lời mẫu</summary>

  > Khi ERP đổi định dạng log, dashboard trông như một ngày yên bình: các alert ERP như 100110, 100111, 100131 biến mất, và không có lỗi nào hiện ra. Luật báo là 100102, level 7.
  >
  > Lý do: regex của decoder con không khớp nữa, nên không trường nào được bóc. Luật nghiệp vụ cần trường như `status` hay `erp.module` nên đều trượt. Bốn luật level 2 kiểm trường có mặt cũng trượt. Dòng log rơi xuống 100101 (level 1), không ghi alert nhưng được đếm. Đủ 5 lần trong 300 giây thì 100102 sinh alert level 7 "format log da doi, decoder dang mu", nhóm `decoder_error`.
  >
  > Mục 2.5.3 gọi đây là rủi ro lớn nhất của decoder tự viết, vì "không có tấn công" và "mất khả năng phát hiện" trông giống hệt nhau.
  >
  > Giới hạn cần biết: theo điều kiện trong `local_rules.xml`, 100101 chỉ bắt dòng còn từ khoá `AUTH `, `EXPORT `, `PERM `, `TXN `. Nếu ứng dụng đổi luôn từ khoá hoặc tên chương trình, dòng log dừng ở 100100 hoặc không qua decoder `erpapp`, và 100102 không báo.

  </details>


---

## Tầng 5. Lớp 3: engine tương quan

*Mục 2.6 và Phụ lục C. Phần tự viết nhiều nhất.*

Tầng này nói về lớp phát hiện thứ ba: engine tương quan `siem_correlator`, phần mã Python do đồ án tự viết trong thư mục `correlation/`. Cứ 60 giây, engine đọc lại các alert Wazuh đã lưu trong Indexer và tìm những nhóm alert thuộc cùng một cuộc tấn công. Wazuh khó ghép chuỗi nhiều bước kéo dài hàng giờ trên nhiều nguồn log; engine bù vào chỗ đó. Hội đồng dễ hỏi sâu phần này nhất, vì nó là đóng góp riêng của đồ án.

Đọc xong tầng này, bạn cần tự làm được các việc sau:
- giải thích ba kiểu luật `threshold`, `distinct`, `sequence` bằng ví dụ có giờ phút;
- đọc một luật trong `smb_attack_chain.yml` và nói nó bắt hành vi gì;
- giải thích điều kiện thứ tự của luật sequence và điểm yếu đã tự nhận;
- giải thích vì sao quét lặp lại không sinh alert trùng.

**Đọc gì:**

- Báo cáo mục 2.6
- `correlation/rules/smb_attack_chain.yml` (140 dòng)
- `correlation/siem_correlator/engine.py` (268 dòng, đọc kỹ nhất)
- Lướt `rules.py`, `sinks.py`, `__main__.py`, `config.py`, `indexer.py`, `tests/test_engine.py`
- `docs/giao-trinh-hieu-he-thong.md`, Chương 3

### Ý tưởng

- [ ] Vì sao cần tầng luật thứ hai (Bảng 2.6): Wazuh xử lý từng dòng log, thời gian thực, trạng thái trong RAM vài giây; engine đọc lại alert đã sinh, chạy định kỳ, nhìn lại 15 phút – 2 giờ và thấy mọi nguồn.

  **Giải thích:**
  > Hệ thống có hai tầng luật vì phải giải hai bài toán khác nhau. Bài toán thứ nhất là nhận ra một sự kiện vừa xảy ra. Bài toán thứ hai là xác định nhiều sự kiện có thuộc cùng một cuộc tấn công hay không. So sánh đời thường: Wazuh giống người bảo vệ kiểm tra từng người qua cửa. Engine giống người xem lại camera mỗi phút để nối các hình ảnh rời rạc thành một câu chuyện.
  >
  > Bảng 2.6 so sánh hai tầng:
  > - Luật Wazuh (`local_rules.xml`, XML) do `wazuh-analysisd` chạy. Nó xử lý từng dòng log thô ngay khi đến. Trạng thái nằm trong RAM, chỉ vài giây. Mỗi lần nó chỉ thấy một loại log. Kết quả vào `wazuh-alerts-*`.
  > - Luật tương quan (`*.yml`, YAML) do `siem_correlator` chạy. Nó đọc lại alert đã sinh từ Indexer. Nó chạy định kỳ 60 giây một lần và nhìn lại từ 15 phút đến 2 giờ. Nó thấy mọi loại alert từ mọi nguồn. Kết quả vào `siem-correlated-*`.
  >
  > Hội đồng có thể hỏi vì sao không dùng `frequency` và `if_matched_sid` của Wazuh. Bạn trả lời theo mục 1.5.3: cơ chế đó chỉ nhận một `if_matched_sid`, không ràng buộc được thứ tự nhiều loại sự kiện, cửa sổ chỉ hợp ở mức vài phút và không đếm được số giá trị khác nhau. Cái giá phải trả là engine phát hiện chậm hơn, tối đa khoảng một chu kỳ quét.

- [ ] `threshold`: đếm số alert theo khoá (`group_by`) trong cửa sổ.

  **Giải thích:**
  > `threshold` là kiểu luật ngưỡng. Nó đếm số alert khớp bộ lọc, tách riêng theo từng khoá. Khoá là trường dùng để chia nhóm, khai báo bằng `group_by`. Cửa sổ là khoảng thời gian nhìn lại, khai báo bằng `window`, tính bằng giây. Giống việc đếm số lần mỗi nhân viên mở kho trong 30 phút.
  >
  > Dự án có hai luật threshold:
  > - `mass_data_export_by_user`: lọc `rule.id` 100130 hoặc 100131 (xuất dữ liệu), `group_by: data.dstuser`, `min_count: 5`, `window: 1800`.
  > - `noisy_agent_high_severity`: lọc `rule.level__gte: 10`, `group_by: agent.name`, `min_count: 20`, `window: 900`.
  >
  > Ví dụ: từ 14:00 đến 14:25, `ketoan1` xuất dữ liệu 6 lần, `nvhung` xuất 2 lần. Lần quét lúc 14:26 nhìn lại 30 phút. Engine sinh một finding cho `ketoan1` với `event_count` bằng 6. Finding là kết quả một luật khớp trên một khoá, sau đó được ghi thành một alert tương quan. `nvhung` chưa đủ 5 lần nên không có gì.
  >
  > Ngưỡng `min_count` được đẩy xuống Indexer dưới dạng `min_doc_count`. Indexer chỉ trả về những khoá đủ ngưỡng, engine không phải tự lọc. Unit test `test_threshold` kiểm tra đúng điều này.

- [ ] `distinct`: đếm số giá trị khác nhau của một trường. `different_field` của Wazuh chỉ so với lần liền trước, nên A, B, A, B vẫn đủ ngưỡng còn A, A, B, C bị ngắt.

  **Giải thích:**
  > `distinct` là kiểu luật đếm số giá trị khác nhau của một trường, theo từng khoá. Luật duy nhất dùng kiểu này là `impossible_travel`: với mỗi tài khoản (`group_by: data.dstuser`), đếm số IP nguồn khác nhau (`distinct_field: data.srcip`) trong các lần đăng nhập thành công. Từ 3 IP trở lên (`min_cardinality: 3`) trong 15 phút thì sinh alert.
  >
  > Wazuh không làm được phép đếm này. Tuỳ chọn `different_field` của Wazuh chỉ so sự kiện hiện tại với sự kiện liền trước (mục 2.6.2). Hệ quả:
  > - Chuỗi IP A, B, A, B: mỗi bước đều khác bước trước, nên Wazuh đếm đủ 4 lần. Thực tế chỉ có 2 IP.
  > - Chuỗi A, A, B, C: bước A sang A bị coi là trùng nên chuỗi bị ngắt. Thực tế có 3 IP khác nhau.
  >
  > Engine làm đúng hơn. Hàm `_run_distinct` xin Indexer danh sách giá trị `data.srcip` của từng tài khoản (tối đa 50 giá trị). Sau đó Python đếm độ dài danh sách và so với `min_cardinality`. Kiểu này không dùng `min_doc_count`. Unit test `test_distinct_respects_cardinality` kiểm tra: `nvhung` có 3 IP thì giữ, `ketoan1` có 2 IP thì loại.

- [ ] `sequence`: nhiều giai đoạn theo thứ tự trên cùng `join_field`.

  **Giải thích:**
  > `sequence` là kiểu luật chuỗi. Luật gồm nhiều giai đoạn (`stages`). Mỗi giai đoạn có bộ lọc riêng và số lần tối thiểu `min_count`. Các giai đoạn phải xảy ra theo thứ tự, trên cùng một giá trị của khoá ghép `join_field`, trong một cửa sổ. Giống việc nối các tấm ảnh camera của cùng một người theo đúng thứ tự thời gian.
  >
  > Dự án có bốn luật sequence: `brute_force_then_success`, `account_takeover_to_exfil`, `scan_then_login_attempt`, `privilege_then_config_change`. Tệp `rules.py` bắt buộc luật sequence có `join_field` và ít nhất 2 giai đoạn.
  >
  > Ví dụ với `scan_then_login_attempt` (ghép theo `data.srcip`, cửa sổ 3600 giây):
  > - 15:00: IP 203.0.113.77 bị firewall chặn nhiều lần, sinh alert quét cổng 100220.
  > - 15:10: cùng IP đó gõ sai mật khẩu ERP, sinh alert 100111.
  > Lần quét kế tiếp thấy IP này có mặt ở cả hai giai đoạn, đúng thứ tự, nên sinh alert mức high.
  >
  > Điểm mạnh của kiểu này: nó nối được log firewall (qua syslog) với log ứng dụng ERP (qua agent). Một luật Wazuh đơn lẻ không làm được việc nối nhiều loại sự kiện có thứ tự như vậy. Đây là kiểu có khả năng biểu đạt mạnh nhất trong ba kiểu.

- [ ] `join_field` quyết định tất cả: alert thiếu trường đó thì giai đoạn không bao giờ ghép được và luật im lặng (ví dụ alert Windows để IP ở `data.win.eventdata.ipAddress`, không ở `data.srcip`).

  **Giải thích:**
  > `join_field` là trường dùng để ghép các giai đoạn của luật sequence. Engine chỉ ghép những alert có **cùng tên trường và cùng giá trị** ở trường đó. Ví dụ `brute_force_then_success` ghép theo `data.srcip`, `account_takeover_to_exfil` ghép theo `data.dstuser`.
  >
  > Nếu một loại alert không có trường đó, Indexer không xếp nó vào nhóm nào khi đếm. Giai đoạn chứa alert đó luôn rỗng, nên luật không bao giờ khớp. Luật cũng không báo lỗi gì. Đây là lỗi im lặng, rất khó phát hiện.
  >
  > Hai ví dụ:
  > - Alert Windows đặt IP ở `data.win.eventdata.ipAddress`, không ở `data.srcip`. Vì vậy không thể trộn alert Windows với alert SSH trong một luật ghép theo `data.srcip`.
  > - Ví dụ thật trong dự án: `privilege_then_config_change` ghép theo `agent.name`. Trước ngày 22/11/2026, sự kiện cấp quyền admin đến qua syslog nên mang agent `wazuh.manager`, còn thay đổi tệp lại mang tên máy endpoint. Hai giá trị khác nhau nên luật chưa từng kích hoạt (mục 4.3). Sau khi gửi sự kiện qua agent `erp01` và bật FIM realtime trên `erp01`, luật mới kích hoạt.
  >
  > Bài học: trước khi viết luật, hãy mở vài alert thật trên Dashboard và kiểm tra trường khoá có mặt ở mọi giai đoạn.


### Cách engine chạy

- [ ] `_clause` dịch YAML thành truy vấn: danh sách thành `terms`; chuỗi có `*` hoặc `?` thành `wildcard`; hậu tố `__gte`, `__lte`, `__gt`, `__lt` thành `range`; còn lại thành `term`.

  **Giải thích:**
  > Hàm `_clause` trong `engine.py` dịch từng cặp trường và giá trị trong bộ lọc YAML thành một mệnh đề truy vấn OpenSearch. OpenSearch là phần mềm lưu và tìm kiếm dữ liệu bên trong Wazuh Indexer. Hàm xét theo thứ tự sau:
  > - Tên trường có hậu tố `__gte`, `__lte`, `__gt`, `__lt` thì thành `range` (so sánh lớn hơn, nhỏ hơn). Ví dụ `rule.level__gte: 10` thành `{"range": {"rule.level": {"gte": 10}}}`.
  > - Giá trị là danh sách thì thành `terms` (khớp một trong các giá trị). Ví dụ `rule.id: ["100130", "100131"]`. Mọi phần tử được đổi sang chuỗi.
  > - Chuỗi có `*` hoặc `?` thì thành `wildcard` (khớp mẫu). Bộ luật hiện tại chưa luật nào dùng kiểu này.
  > - Còn lại thành `term` (khớp đúng một giá trị). Ví dụ `rule.groups: "syscheck"`.
  >
  > Hàm `build_filter` gọi `_clause` cho mọi cặp, rồi engine đặt tất cả vào `bool.filter` cùng điều kiện thời gian trên `@timestamp`. Vì vậy các điều kiện luôn nối với nhau bằng VÀ. Muốn HOẶC trong một trường thì dùng danh sách. Unit test `test_build_filter_range_suffix` kiểm tra hai cách dịch `range` và `terms`.
  >
  > Điểm dễ nhầm: hậu tố được xét trước. Vì thế `rule.level__gte` không bao giờ bị hiểu thành tên trường thật.

- [ ] Mỗi luật chạy trên cửa sổ `[now − window, now)`. Threshold và sequence đếm bằng `terms` + `min_doc_count` với `size: 0`; distinct lấy số giá trị khác nhau từ Indexer rồi so ngưỡng `min_cardinality` ở phía Python. Luật sequence tốn một truy vấn mỗi giai đoạn và lấy `min`/`max` của `@timestamp`.

  **Giải thích:**
  > Mỗi lần quét, mỗi luật nhìn vào cửa sổ `[now − window, now)`. Ngoặc vuông nghĩa là lấy cả mốc đầu, ngoặc tròn nghĩa là không lấy mốc cuối. Ví dụ luật 1800 giây quét lúc 10:30:00 sẽ xét các alert từ 10:00:00 đến trước 10:30:00.
  >
  > Engine không kéo từng alert về để tự đếm. Nó gửi một truy vấn có `size: 0`, nghĩa là không trả về tài liệu nào, chỉ trả về kết quả tổng hợp (aggregation). Phép tổng hợp `terms` chia alert theo khoá, tối đa 500 khoá (`MAX_BUCKETS`). Kèm theo `min_doc_count` để bỏ các khoá chưa đủ ngưỡng. Bên trong mỗi khoá còn có:
  > - `min` của `@timestamp`: thời điểm sự kiện sớm nhất (`first_seen`);
  > - với threshold: 3 alert mẫu làm chứng cứ (`top_hits`);
  > - với sequence: thêm `max` của `@timestamp` (`last_seen`).
  >
  > Luật sequence tốn một truy vấn cho mỗi giai đoạn, dùng chung cho mọi khoá. Với bảy luật hiện tại, mỗi vòng quét gửi 12 truy vấn: 9 cho bốn luật sequence (2 + 3 + 2 + 2 giai đoạn) và 3 cho ba luật còn lại.
  >
  > Lợi ích: Indexer làm việc đếm, engine rất nhẹ. Giới hạn suy ra từ mã (chưa kiểm chứng): nếu có hơn 500 khoá trong một cửa sổ, các khoá vượt quá sẽ bị bỏ qua.

- [ ] Điều kiện thứ tự `first[i] ≤ last[i+1]`. Không dùng `last[i] ≤ first[i+1]` vì kẻ tấn công thường vẫn dò mật khẩu tiếp sau khi đã vào được.

  **Giải thích:**
  > Một khoá được coi là khớp luật sequence khi nó có mặt ở mọi giai đoạn, và với mọi cặp giai đoạn liền kề thì `first[i] ≤ last[i+1]`. `first` là thời điểm sớm nhất, `last` là thời điểm muộn nhất của giai đoạn đó. Bằng lời: giai đoạn trước phải **bắt đầu** trước khi giai đoạn sau **kết thúc**.
  >
  > Điều kiện chặt hơn là `last[i] ≤ first[i+1]`: giai đoạn trước phải xong hẳn rồi giai đoạn sau mới bắt đầu. Đồ án không dùng nó vì sẽ bỏ sót kịch bản thật. Ví dụ với `brute_force_then_success`:
  > - 10:00 đến 10:05: một IP dò mật khẩu liên tục.
  > - 10:03: IP đó đăng nhập thành công, nhưng công cụ dò vẫn chạy tiếp tới 10:05.
  > Điều kiện lỏng: 10:00 ≤ 10:03, khớp. Điều kiện chặt: 10:05 ≤ 10:03, sai, nên bỏ sót.
  >
  > Điều kiện lỏng vẫn loại được chuỗi ngược hoàn toàn. Unit test `test_sequence_order` có IP `5.6.7.8` đăng nhập thành công trước mọi lần dò. Lúc đó `first` của giai đoạn dò muộn hơn `last` của giai đoạn đăng nhập, nên IP này bị loại. IP `1.2.3.4` đúng thứ tự thì được giữ.

- [ ] Điểm yếu đã tự nhận: điều kiện lỏng có thể sinh critical giả (đăng nhập 09:05, xuất 09:10 và 09:20, sai 3 lần lúc 09:30, đăng nhập lại 09:50). Phương án sửa bằng tầng xác minh chưa làm.

  **Giải thích:**
  > Điều kiện `first[i] ≤ last[i+1]` xét từng cặp giai đoạn riêng rẽ, mỗi cặp dùng mốc sớm nhất và mốc muộn nhất. Nó không đòi các sự kiện nối nhau trên cùng một dòng thời gian. Vì vậy nó có thể sinh alert critical giả.
  >
  > Ví dụ trong mục 2.6.4, áp vào `account_takeover_to_exfil` cho một nhân viên:
  > - 09:05: đăng nhập thành công.
  > - 09:10 và 09:20: xuất báo cáo.
  > - 09:30: gõ sai mật khẩu 3 lần.
  > - 09:50: đăng nhập lại thành công.
  > Giai đoạn 1 (sai mật khẩu) có first là 09:30. Giai đoạn 2 (đăng nhập) có first 09:05, last 09:50. Giai đoạn 3 (xuất) có first 09:10, last 09:20. Kiểm tra: 09:30 ≤ 09:50 đúng; 09:05 ≤ 09:20 đúng. Luật khớp và sinh alert critical. Thực tế việc xuất dữ liệu xảy ra trước lần gõ sai, nên đây không phải chuỗi chiếm tài khoản.
  >
  > Kết luận này đến từ phân tích mã nguồn, chưa dựng thực nghiệm. Phương án sửa đã thiết kế: thêm tầng xác minh thứ hai chỉ chạy trên các khoá ứng viên, dùng con trỏ thời gian tiến dần qua từng giai đoạn bằng sự kiện thật. Đến ngày 20/11/2026 phương án này chưa được làm; `engine.py` vẫn dùng điều kiện cũ.
  >
  > Trước hội đồng, hãy nói thẳng điểm yếu này. FP bằng 0 trên log nền không chứng minh tình huống này không xảy ra.

- [ ] `_id` tất định: `bucket = floor(first_seen / window)`, `_id = sha1("rule_id|key|bucket")`. Quét chồng lấn thì ghi đè, không nhân bản; neo theo sự kiện sớm nhất chứ không theo giờ quét; có 2 unit test bảo vệ.

  **Giải thích:**
  > Correlator quét 60 giây một lần, còn cửa sổ luật dài tới 7200 giây. Vì vậy cùng một sự cố được nhìn thấy ở hàng chục lần quét liên tiếp. Nếu mỗi lần quét ghi một alert mới, một vụ tấn công thành hàng chục alert trùng.
  >
  > Cách giải là định danh tất định. `_id` là mã định danh của một tài liệu trong Indexer. Tất định nghĩa là cùng đầu vào thì luôn ra cùng kết quả. Công thức trong `Finding.doc_id`:
  > - `bucket = floor(first_seen / window)`: chia dòng thời gian thành các ô dài bằng cửa sổ, rồi lấy số thứ tự ô chứa sự kiện sớm nhất.
  > - `_id = sha1("rule_id|key|bucket")`. `sha1` là hàm băm, biến một chuỗi bất kỳ thành chuỗi 40 ký tự cố định.
  > Engine ghi bằng lệnh PUT vào đúng `_id` đó, nên lần ghi sau đè lên lần trước.
  >
  > Vì sao neo theo sự kiện, không theo giờ quét. Test `test_doc_id_stable_across_bucket_boundary` tái hiện một lỗi thật. Luật `brute_force_then_success` (ô 30 phút) có sự kiện lúc 12:36:04 giờ Việt Nam. Hai lần quét lúc 12:59:20 và 13:05:21 nằm ở hai ô khác nhau (12:30 đến 13:00 và 13:00 đến 13:30). Neo theo giờ quét thì ra 2 alert. Neo theo sự kiện 12:36:04 thì cả hai lần đều thuộc ô 12:30 đến 13:00, nên cùng `_id`. Test thứ hai là `test_doc_id_stable`. Tên index `siem-correlated-YYYY.MM.DD` cũng lấy theo ngày của sự kiện.
  >
  > Giới hạn suy ra từ mã (chưa kiểm chứng): tấn công kéo dài hơn cửa sổ thì sự kiện cũ trượt ra ngoài, `first_seen` dịch sang ô mới và có thể sinh alert thứ hai.

- [ ] Hệ quả: `@timestamp` của alert tương quan trôi theo giờ quét, nên MTTD phải đo từ log của correlator.

  **Giải thích:**
  > Hàm `to_document` gán `@timestamp` của alert tương quan bằng `window_end`, tức là giờ của lần quét. Mỗi lần quét sau ghi đè cùng `_id`, nên `@timestamp` được cập nhật thành giờ quét mới nhất. Nó trôi dần về sau.
  >
  > Ví dụ: chuỗi tấn công bắt đầu 10:02 và correlator phát hiện ở lần quét 10:07. Các lần quét tiếp theo vẫn thấy chuỗi này cho tới khoảng 11:02, mỗi lần ghi đè một lần. Alert cuối cùng có thể mang `@timestamp` gần 11:02. Nếu lấy `@timestamp` trừ giờ sự kiện, bạn sẽ được gần 1 giờ, trong khi độ trễ thật chỉ khoảng 5 phút.
  >
  > Vì vậy MTTD không được đo bằng `@timestamp`. MTTD (Mean Time To Detect) là thời gian trung bình từ lúc sự kiện xảy ra đến lúc hệ thống phát hiện. Đồ án đo nó từ log của correlator, nơi ghi lại lần đầu finding xuất hiện (mục 2.6.5).
  >
  > Tài liệu alert vẫn giữ các mốc ổn định khác: `first_seen` (sự kiện sớm nhất), `window_start`, `window_end`. Hội đồng có thể hỏi vì sao không sửa `@timestamp` cho bằng `first_seen`. Câu trả lời trung thực: đây là hệ quả đã biết của thiết kế ghi đè, đã được ghi trong báo cáo, và phép đo đã tránh nó.


### Bảy luật (Bảng 2.8)

- [ ] **brute_force_then_success**: sequence, 30 phút, khoá srcip, critical.

  **Giải thích:**
  > `brute_force_then_success` phát hiện một IP dò mật khẩu rồi đăng nhập thành công. Đây là dấu hiệu tài khoản đã bị chiếm. Mô tả trong YAML khuyên khoá tài khoản và đổi mật khẩu.
  >
  > Thông số: kiểu `sequence`, `window: 1800` (30 phút), `join_field: data.srcip`, mức `critical`, MITRE T1110 (dò mật khẩu). Hai giai đoạn:
  > - `do_mat_khau`: `rule.id` 100120 (dò mật khẩu ERP), 100121 (rải mật khẩu ERP), 5710 và 5712 (luật SSH có sẵn của Wazuh), 60122 (Windows).
  > - `dang_nhap_thanh_cong`: 100110, 100122, 100123 (đăng nhập ERP, kể cả ngoài giờ), 5715 và 40112 (SSH), 60106 (Windows).
  >
  > Giai đoạn 1 dùng 100120 và 100121. Đây là các alert đã gom sẵn ở lớp 2 (ví dụ 100120 là 6 lần thất bại trong 120 giây, cùng IP, cùng tài khoản). Vì vậy luật này chỉ bắt được khi lớp 2 đã báo dò mật khẩu.
  >
  > Ví dụ: 09:00 IP 203.0.113.77 làm 100120 kích hoạt; 09:04 cùng IP đăng nhập thành công (100110). Lần quét kế tiếp sinh alert critical với đối tượng là IP này. Luật đã kích hoạt trong kịch bản full (mục 4.7) và trong tấn công SSH thật ngày 22/11 và 26/11/2026 với IP attacker 172.19.0.9.

- [ ] **account_takeover_to_exfil**: sequence, 1 giờ, khoá dstuser; ≥ 3 lần thất bại, rồi thành công, rồi xuất dữ liệu; critical.

  **Giải thích:**
  > `account_takeover_to_exfil` phát hiện chuỗi chiếm tài khoản rồi lấy dữ liệu trên cùng một tài khoản. Thông số: kiểu `sequence`, `window: 3600` (1 giờ), `join_field: data.dstuser`, mức `critical`, MITRE T1110 (dò mật khẩu), T1078 (dùng tài khoản hợp lệ), T1567 (đưa dữ liệu ra ngoài). Ba giai đoạn:
  > - `bi_do_mat_khau`: `rule.id` 100111 (đăng nhập thất bại), `min_count: 3`.
  > - `dang_nhap_thanh_cong`: 100110, 100122, 100123.
  > - `xuat_du_lieu`: 100130, 100131.
  >
  > Giai đoạn 1 dùng alert thô 100111, không dùng 100120. Nhờ vậy luật vẫn bắt được kẻ tấn công cố tình dò chậm, dưới ngưỡng 6 lần trong 120 giây của lớp 2. Báo cáo ghi nhận lớp 3 vẫn phát hiện chuỗi này khi kẻ tấn công chạy dưới mọi ngưỡng của lớp 2 (mục 4.8).
  >
  > Ví dụ: 10:02, 10:03, 10:04 tài khoản `nvhung` đăng nhập sai; 10:06 đăng nhập thành công; 10:15 và 10:20 xuất dữ liệu khách hàng. Ba giai đoạn đều có `nvhung`, đúng thứ tự, trong 1 giờ, nên sinh alert critical. Chỉ tầng 3 mới diễn đạt được luật này, vì nó trải qua ba loại sự kiện khác nhau.

- [ ] **impossible_travel**: distinct, 15 phút, khoá dstuser, ≥ 3 IP khác nhau, high. Thực chất chỉ đếm số IP, không dùng dữ liệu địa lý.

  **Giải thích:**
  > `impossible_travel` phát hiện một tài khoản đăng nhập thành công từ nhiều IP khác nhau trong thời gian ngắn. Thông số: kiểu `distinct`, `window: 900` (15 phút), `group_by: data.dstuser`, `distinct_field: data.srcip`, `min_cardinality: 3`, mức `high`, MITRE T1078. Bộ lọc gồm các luật đăng nhập thành công: 100110, 100122, 100123, 5715, 40112.
  >
  > Tên luật dễ gây hiểu nhầm. Ở các sản phẩm thương mại, “impossible travel” thường nghĩa là dùng vị trí địa lý của IP để thấy hai lần đăng nhập cách nhau quá xa về khoảng cách (chưa kiểm chứng trong dự án). Luật của đồ án **chỉ đếm số IP**, không dùng dữ liệu địa lý. Mô tả trong YAML ghi đúng bản chất: “tài khoản dùng chung hoặc thông tin đăng nhập bị rò rỉ”.
  >
  > Trong kịch bản impossible-travel (mục 4.7), lớp 1–2 chỉ sinh 4 alert đăng nhập thành công mức 3, không alert nào vượt ngưỡng người trực theo dõi. Lớp 3 đếm được 4 IP khác nhau của `nvhung` trong 15 phút và sinh 1 alert mức high.
  >
  > Nếu hội đồng hỏi về GeoIP, hãy trả lời thẳng là không dùng. Khi áp dụng thật, mạng có NAT hoặc VPN có thể làm số IP sai lệch (suy luận, chưa kiểm chứng).

- [ ] **scan_then_login_attempt**: sequence, 1 giờ, khoá srcip, high.

  **Giải thích:**
  > `scan_then_login_attempt` phát hiện một IP quét cổng rồi chuyển sang thử đăng nhập. Đây là thứ tự quen thuộc của tấn công: trinh sát trước, khai thác sau. Thông số: kiểu `sequence`, `window: 3600` (1 giờ), `join_field: data.srcip`, mức `high`, MITRE T1046 (quét dịch vụ mạng) và T1110 (dò mật khẩu). Hai giai đoạn:
  > - `quet_cong`: `rule.id` 100220 (15 lần bị firewall chặn trong 60 giây).
  > - `thu_dang_nhap`: 100111, 100110, 100122, 100123 (ERP), 5710, 5715, 40112 (SSH).
  >
  > Giai đoạn 2 chấp nhận cả đăng nhập sai lẫn đăng nhập đúng. Ý nghĩa là IP vừa quét đã xuất hiện trong log đăng nhập, bất kể kết quả.
  >
  > Điểm đáng nói với hội đồng: luật này nối hai nguồn log khác nhau. Log firewall đến qua syslog, log ERP đến qua agent. Chúng chỉ chung nhau trường `data.srcip`. Trong kịch bản scan-then-login (mục 4.7), lớp 1–2 sinh 8 alert, lớp 3 gộp thành 1 alert với đối tượng 203.0.113.77.
  >
  > Lưu ý thêm: 100220 cũng kích hoạt active response `firewall-drop`, chặn IP 600 giây. Nếu chặn thành công, kẻ tấn công có thể không vào được giai đoạn 2 trong thời gian đó.

- [ ] **privilege_then_config_change**: sequence, 2 giờ, khoá agent.name; cấp quyền admin rồi thay đổi tệp (FIM); high.

  **Giải thích:**
  > `privilege_then_config_change` phát hiện trên cùng một máy có sự kiện cấp quyền admin, rồi có thay đổi tệp. Đây là dấu hiệu leo thang đặc quyền rồi cài chốt. Thông số: kiểu `sequence`, `window: 7200` (2 giờ, dài nhất trong bảy luật), `join_field: agent.name`, mức `high`, MITRE T1078 và T1543. Hai giai đoạn:
  > - `cap_quyen_admin`: `rule.id` 100140, 100141 (cấp quyền trong ERP), 5402, 5403 (sudo, luật có sẵn), 60112 (Windows).
  > - `doi_file_cau_hinh`: `rule.groups: "syscheck"`, tức mọi alert FIM. FIM (File Integrity Monitoring) là module syscheck của Wazuh, báo khi tệp bị thêm, sửa hoặc xoá.
  >
  > Giai đoạn 2 khớp mọi alert FIM trên cùng máy, không riêng tệp cấu hình. Đây là suy luận từ bộ lọc, nên nhớ khi bị hỏi.
  >
  > Luật kích hoạt lần đầu ở lần đo Recall thứ 4 ngày 22/11/2026, trên `erp01`. Trước đó nó không thể kích hoạt vì sự kiện cấp quyền đến qua syslog mang agent `wazuh.manager`, và FIM realtime trên `/etc/erpapp` chưa bật ở `erp01`. Cùng ngày, tấn công SSH thật vào `fs01` cũng làm luật kích hoạt với đối tượng `fs01`.
  >
  > Cửa sổ 7200 giây là lý do cửa sổ đo FP chỉ bắt đầu 2 giờ sau đợt tấn công cuối.

- [ ] **noisy_agent_high_severity**: threshold, 15 phút, khoá agent.name, ≥ 20 alert level ≥ 10, medium.

  **Giải thích:**
  > `noisy_agent_high_severity` phát hiện một máy sinh quá nhiều cảnh báo mức cao trong thời gian ngắn. Thông số: kiểu `threshold`, `window: 900` (15 phút), `group_by: agent.name`, `min_count: 20`, bộ lọc `rule.level__gte: 10`, mức `medium`. Đây là luật duy nhất không gắn mã MITRE.
  >
  > Bằng lời: một máy có từ 20 alert mức 10 trở lên trong 15 phút. Mô tả trong YAML nêu hai khả năng. Máy có thể đã nhiễm mã độc. Hoặc một luật đang cấu hình sai và gây nhiễu, cần tinh chỉnh.
  >
  > Luật này cho thấy cách dùng hậu tố `__gte`: hàm `_clause` dịch `rule.level__gte: 10` thành truy vấn `range` trên trường `rule.level`.
  >
  > Vì sao mức chỉ là medium: luật không chỉ ra một kiểu tấn công cụ thể. Nó là tín hiệu để người trực mở máy đó ra xem. Trong hai cửa sổ đo FP bổ sung (23–26/11 và 26–30/11/2026), lớp 1–2 không có alert nào mức từ 10 trở lên, nên luật này không có gì để đếm.

- [ ] **mass_data_export_by_user**: threshold, 30 phút, khoá dstuser, ≥ 5 lần xuất, high.

  **Giải thích:**
  > `mass_data_export_by_user` phát hiện một người dùng xuất dữ liệu lặp đi lặp lại. Thông số: kiểu `threshold`, `window: 1800` (30 phút), `group_by: data.dstuser`, `min_count: 5`, bộ lọc `rule.id` 100130 hoặc 100131, mức `high`, MITRE T1567. Mô tả trong YAML gắn nó với tình huống nhân viên lấy dữ liệu khách hàng trước khi nghỉ việc.
  >
  > Cần phân biệt với luật 100131 ở lớp 2. Luật 100131 bắt **một** lần xuất lớn, từ 10000 dòng trở lên. Luật tương quan này bắt **nhiều** lần xuất, kể cả mỗi lần đều nhỏ. Ví dụ `ketoan1` xuất 6 lần, mỗi lần 500 dòng, từ 14:00 đến 14:25: không lần nào chạm 100131, nhưng luật này vẫn sinh alert.
  >
  > Trong kịch bản exfil, 6 lần xuất của `nvhung` gộp thành 1 alert. Trong kịch bản insider, đối tượng là `ketoan1` (mục 4.7).
  >
  > Giới hạn đã nêu ở mục 4.8: nội gián lấy dữ liệu chậm trong 60 ngày, mỗi 30 phút chưa tới 5 lần, sẽ không bị phát hiện. Cửa sổ 30 phút không nhìn đủ xa.

- [ ] Nhánh luật SSH/Windows (5710, 5715, 40112, 60106…): SSH đã chạy thật ngày 22/11 và 26/11 (40112 và brute_force_then_success được kích hoạt); Windows chưa kiểm chứng.

  **Giải thích:**
  > Ngoài ID luật tự viết (dải 100xxx), một số luật tương quan còn liệt kê ID luật có sẵn của Wazuh cho SSH và Windows. Mục đích là để cùng một luật bắt được cả tấn công vào máy chủ Linux qua SSH và vào máy Windows.
  > - SSH: 5710, 5712 (dò mật khẩu), 5715, 40112 (đăng nhập thành công), 5402, 5403 (sudo).
  > - Windows: 60122, 60106, 60112.
  >
  > Nhánh SSH đã chạy thật. Ngày 22/11/2026, container attacker (IP 172.19.0.9) chạy `full-attack.sh` rồi `privesc.sh` vào `fs01`. Lớp 1–2 sinh 135 alert từ luật có sẵn, trong đó có 5710, 5712, 40112, 5402/5403. Lớp 3 sinh `brute_force_then_success` với đối tượng 172.19.0.9 và `privilege_then_config_change` với đối tượng `fs01`. Buổi demo tự động ngày 26/11/2026 lặp lại đúng kết quả này. Chú thích trong YAML ghi một phát hiện từ lần chạy thật: với SSH, 5715 không phát, còn 40112 có phát và có sẵn `data.srcip`.
  >
  > Nhánh Windows chưa kiểm chứng, vì lab không có agent Windows. Các ID Windows được ánh xạ theo tài liệu Wazuh.
  >
  > Lưu ý khi đọc báo cáo: mục 2.6.7 và mục 4.9 vẫn ghi cả nhánh SSH lẫn Windows “chưa được kiểm chứng bằng log thật”. Câu đó đã cũ so với mục 4.2. Bạn nên sửa lại cho khớp trước khi nộp.

- [ ] Lỗi 100122/100123: luật chỉ coi 100110 là đăng nhập thành công nên ngoài giờ không ghép được chuỗi. Sửa ngày 20/11 ở 4 luật, thêm test `test_dang_nhap_thanh_cong_gom_ca_ngoai_gio`.

  **Giải thích:**
  > Lỗi này là khoảng trống của bộ luật, được tìm ra khi phân tích FN (bỏ sót) của lần đo Recall thứ nhất.
  >
  > Cơ chế: 100122 và 100123 là luật con của 100110. Luật con chỉ được xét khi luật cha đã khớp. Ngoài giờ hành chính (100122) hoặc cuối tuần (100123), một lần đăng nhập thành công khớp cả cha lẫn con. Khi đó Wazuh chỉ ghi alert của luật con. Alert mang `rule.id` 100122 hoặc 100123, không mang 100110.
  >
  > Hệ quả: các luật tương quan chỉ tìm 100110 sẽ không thấy lần đăng nhập nào ngoài giờ. Lần đo Recall thứ nhất chạy Chủ nhật 18/10/2026 chỉ đạt 3/6. Bỏ sót kịch bản full (2 luật) và impossible-travel.
  >
  > Cách sửa ngày 20/11/2026: thêm 100122, 100123 vào bộ lọc đăng nhập thành công của bốn luật `brute_force_then_success`, `account_takeover_to_exfil`, `impossible_travel`, `scan_then_login_attempt`. Unit test `test_dang_nhap_thanh_cong_gom_ca_ngoai_gio` duyệt mọi bộ lọc. Bộ lọc nào có 100110 mà thiếu 100122 hoặc 100123 thì test báo lỗi. Sau khi sửa, 9/9 test đạt.
  >
  > Kiểm chứng: lần 3 ngoài giờ (17:32 đến 17:38 ngày 20/11) đạt 6/6, có 8 alert 100122 và không alert 100110 nào. Lần 4 Chủ nhật 22/11 đạt 7/7, có 7 alert 100123.
  >
  > Bài học để nói với hội đồng: luật dựa vào ID của luật cha sẽ hỏng khi có luật con mới.


### Mã nguồn

- [ ] Sáu module: `config.py` đọc biến môi trường; `indexer.py` client REST; `rules.py` nạp và kiểm tra YAML; `engine.py` chạy ba kiểu luật, sinh `Finding`; `sinks.py` có `IndexerSink` và `ManagerSink` (mặc định tắt); `__main__.py` vòng lặp, cờ `--once`, `--dry-run`.

  **Giải thích:**
  > Gói `siem_correlator` chia thành sáu module, mỗi module một việc:
  > - `config.py`: đọc cấu hình từ biến môi trường bằng `Settings.from_env()`.
  > - `indexer.py`: client REST mỏng cho OpenSearch. REST là cách gọi dịch vụ qua HTTP. Có `ping`, `search`, `index_doc` (ghi bằng PUT với `_id` tự tính), `ensure_index_template`.
  > - `rules.py`: nạp mọi tệp `.yml`/`.yaml` trong thư mục luật và kiểm tra hợp lệ. Tệp lỗi bị bỏ qua và ghi log. Trùng `id` luật thì dừng.
  > - `engine.py`: dịch YAML thành truy vấn, chạy ba kiểu luật, sinh `Finding`.
  > - `sinks.py`: đường ra. `IndexerSink` tạo index template rồi ghi vào `siem-correlated-YYYY.MM.DD`. `ManagerSink` gửi JSON vào socket của Wazuh manager để alert đi qua luật 100901–100903. Nó chỉ bật khi đặt `MANAGER_SOCKET`; `docker-compose.yml` không đặt biến này nên mặc định tắt.
  > - `__main__.py`: chờ Indexer tối đa 30 lần × 10 giây, nạp luật, rồi lặp quét mỗi `POLL_INTERVAL` giây. Cờ `--once` chạy một vòng rồi thoát. Cờ `--dry-run` chỉ in finding, không ghi gì.
  >
  > Một hệ quả từ mã: luật chỉ được nạp một lần lúc khởi động. Sửa YAML xong phải khởi động lại container `correlator`. Thư mục luật được mount chỉ đọc vào `/app/rules`.

- [ ] Tổng 671 dòng. Biến môi trường chính: `INDEXER_URL`, `RULES_PATH`, `POLL_INTERVAL`, `MANAGER_SOCKET`.

  **Giải thích:**
  > Engine có tổng 671 dòng Python trong 7 tệp: sáu module chính cộng `__init__.py` (9 dòng). Riêng `engine.py` có 268 dòng. Thư viện ngoài chỉ có `requests` và PyYAML.
  >
  > Cấu hình đọc hoàn toàn từ biến môi trường. Biến môi trường là giá trị đặt bên ngoài chương trình, ở đây do `docker-compose.yml` truyền vào container. Bốn biến chính:
  > - `INDEXER_URL`: địa chỉ Indexer. Trong compose là `https://wazuh.indexer:9200`, tên máy nội bộ của mạng Docker.
  > - `RULES_PATH`: thư mục chứa luật YAML. Trong container là `/app/rules`.
  > - `POLL_INTERVAL`: chu kỳ quét, 60 giây.
  > - `MANAGER_SOCKET`: đường dẫn socket của manager. Để trống thì `ManagerSink` tắt.
  >
  > Các biến khác: `INDEXER_USERNAME`, `INDEXER_PASSWORD`, `INDEXER_VERIFY_CERTS` (compose đặt `false` vì chứng chỉ tự ký), `ALERTS_INDEX` (mặc định `wazuh-alerts-*`), `OUTPUT_INDEX_PREFIX` (mặc định `siem-correlated`), `LOG_LEVEL`.
  >
  > `config.py` còn đọc `LOOKBACK_SLACK`, nhưng không module nào dùng giá trị này. Nếu bị hỏi, hãy nói đó là biến thừa.

- [ ] Tên hàm trong `engine.py`: `_clause`, `build_filter`, `_run_threshold`, `_run_distinct`, `_stage_buckets`, `_run_sequence`, `run`, `Finding.doc_id`, `Finding.anchor`.

  **Giải thích:**
  > Các hàm và thuộc tính trong `engine.py`, theo thứ tự một vòng chạy:
  > - `run(rule, now)`: điểm vào. Tính cửa sổ `[now − window, now)`, chọn runner theo `rule.type`. Nếu runner lỗi thì ghi log và trả danh sách rỗng, để một luật hỏng không làm dừng cả vòng quét.
  > - `_clause(field, value)`: dịch một cặp trường và giá trị thành `range`, `terms`, `wildcard` hoặc `term`.
  > - `build_filter(filters)`: gọi `_clause` cho mọi cặp trong bộ lọc.
  > - `_run_threshold`: một truy vấn `terms` với `min_doc_count`, lấy thêm `first_seen` và 3 alert mẫu.
  > - `_run_distinct`: một truy vấn, lấy danh sách giá trị khác nhau, rồi so số lượng với `min_cardinality`.
  > - `_stage_buckets`: một truy vấn cho một giai đoạn, trả về số lần, `first` và `last` theo từng khoá.
  > - `_run_sequence`: gọi `_stage_buckets` cho mọi giai đoạn, lấy giao các khoá, kiểm tra `first[i] ≤ last[i+1]`.
  > - `Finding.anchor`: mốc của sự kiện, là `first_seen`, nếu thiếu thì là `window_end`.
  > - `Finding.doc_id`: `_id` tất định tính từ `anchor`.
  >
  > Hàm `to_document` đổi finding thành tài liệu JSON để ghi vào Indexer.


### Tự kiểm tra

- [ ] Giải thích bằng lời luật account_takeover_to_exfil, rồi chỉ ra từng dòng tương ứng trong YAML. *(Gợi ý: Hình 2.3.)*

  <details><summary>Trả lời mẫu</summary>

  > Luật `account_takeover_to_exfil` báo động khi cùng một tài khoản bị đăng nhập sai ít nhất 3 lần, sau đó đăng nhập thành công, rồi xuất dữ liệu, tất cả trong 1 giờ. Mức của nó là critical.
  >
  > Đối chiếu từng dòng trong YAML:
  > - `type: sequence`: các bước phải theo thứ tự.
  > - `join_field: data.dstuser`: ghép theo tên tài khoản.
  > - `window: 3600`: nhìn lại 1 giờ.
  > - Giai đoạn `bi_do_mat_khau`: `rule.id: ["100111"]`, `min_count: 3`.
  > - Giai đoạn `dang_nhap_thanh_cong`: `rule.id` 100110, 100122, 100123.
  > - Giai đoạn `xuat_du_lieu`: `rule.id` 100130, 100131.
  > - `severity: critical`, `mitre: [T1110, T1078, T1567]`.
  >
  > Ví dụ: `nvhung` sai mật khẩu lúc 10:02, 10:03, 10:04, đăng nhập được lúc 10:06, xuất dữ liệu lúc 10:15. Lần quét kế tiếp sinh một alert critical.
  >
  > Lưu ý: Hình 2.3 và đoạn YAML in trong mục 2.6.2 còn là bản cũ, chỉ có 100110. Tệp thật đã thêm 100122, 100123 từ ngày 20/11/2026 (Hình 2.3, mục 2.6.2 và 2.6.7).

  </details>

- [ ] Chạy lại correlator 10 lần trên cùng một sự cố mà vẫn chỉ có 1 alert. Vì sao? *(Gợi ý: Mục 2.6.5.)*

  <details><summary>Trả lời mẫu</summary>

  > Vì mỗi alert tương quan có `_id` tất định, nên 10 lần chạy đều ghi vào cùng một tài liệu. Lần sau ghi đè lần trước, không tạo bản mới.
  >
  > `_id` được tính bằng `sha1("rule_id|key|bucket")`, với `bucket = floor(first_seen / window)`. Cả ba thành phần đều không phụ thuộc giờ quét. `rule_id` và `key` (ví dụ IP hoặc tài khoản) giữ nguyên. `first_seen` là thời điểm sự kiện sớm nhất của sự cố, nên cũng giữ nguyên. Engine ghi bằng lệnh PUT vào đúng `_id` đó. Tên index cũng lấy theo ngày của `first_seen`, nên các lần ghi rơi vào cùng index.
  >
  > Nếu neo theo giờ quét, hai lần quét nằm hai bên mốc chia ô sẽ ra hai `_id` khác nhau. Lỗi này đã xảy ra thật. Hai unit test `test_doc_id_stable` và `test_doc_id_stable_across_bucket_boundary` giữ bất biến này. Cái giá là `@timestamp` trôi theo lần ghi cuối, nên MTTD được đo từ log của correlator (mục 2.6.5).

  </details>

- [ ] Vì sao kịch bản impossible-travel chỉ lớp 3 bắt được? *(Gợi ý: Mục 4.7.)*

  <details><summary>Trả lời mẫu</summary>

  > Vì trong kịch bản này không có sự kiện đơn lẻ nào trông bất thường. Chỉ khi đếm số IP khác nhau của cùng một tài khoản mới thấy vấn đề, và Wazuh không làm được phép đếm đó.
  >
  > Kịch bản gồm 4 lần đăng nhập thành công của `nvhung` từ 4 IP khác nhau trong 15 phút. Ở lớp 1–2, mỗi lần chỉ sinh một alert đăng nhập thành công mức 3, thấp hơn mọi ngưỡng người trực chú ý. Wazuh có `different_field`, nhưng tuỳ chọn này chỉ so với sự kiện liền trước, nên không đếm đúng số giá trị khác nhau.
  >
  > Lớp 3 có kiểu luật `distinct`. Luật `impossible_travel` nhóm theo `data.dstuser`, đếm số `data.srcip` khác nhau, đủ 3 thì báo. Kết quả là 4 alert mức 3 ở lớp 1–2, còn lớp 3 sinh 1 alert mức high cho `nvhung` (mục 4.7, mục 2.6.2).

  </details>


---

## Tầng 6. Triển khai và vận hành

*Chương 3.*

Tầng này nói về việc biến thiết kế thành hệ thống chạy thật và giữ nó ổn định nhiều tuần (Chương 3): chuẩn bị máy chủ, dựng stack, cấu hình manager, cài agent, kiểm thử luật, 15 sự cố đã gặp, đợt chạy trên VPS từ 18/10/2026. Stack là tập container chạy cùng nhau: manager, indexer, dashboard, correlator.

Mọi con số ở Chương 4 đều đo trên hệ thống này, và hội đồng hay hỏi về khó khăn thực tế khi triển khai.

Đọc xong, bạn cần tự làm được các việc sau:
- kể thứ tự dựng lại hệ thống trên một máy mới và lý do của từng bước;
- kể trôi chảy ít nhất bảy sự cố trong Bảng 3.4;
- giải thích vì sao trên VPS dùng SSH tunnel thay cho UFW;
- đọc một dòng `health.log` và biết khi nào phải xử lý.

**Đọc gì:**

- Báo cáo Chương 3
- `scripts/deploy.sh`, `vps-deploy.sh`
- `docker/single-node/docker-compose.vps.yml`
- `docs/runbook-deploy.md`, `docs/so-tay-van-hanh.md`
- `data/results/deploy-log.md`

### Dựng hệ thống

- [ ] `vm.max_map_count=262144`: Indexer dùng mmap, giá trị mặc định thấp làm container bật rồi tắt liên tục. Đây là thiết lập của nhân máy chủ, không phải của container.

  **Giải thích:**
  > Indexer (OpenSearch) dùng mmap. mmap là kỹ thuật ánh xạ tệp vào bộ nhớ ảo, để đọc tệp giống như đọc RAM. Mỗi chỉ mục cần nhiều vùng ánh xạ như vậy. `vm.max_map_count` là số vùng ánh xạ tối đa một tiến trình được phép có. Giá trị mặc định của Linux quá thấp so với yêu cầu, nên container Indexer khởi động rồi tắt, lặp đi lặp lại.
  >
  > Đây là thiết lập của **nhân hệ điều hành máy chủ**. Container dùng chung nhân với máy chủ, nên không thể đặt giá trị này từ trong container. Phải chạy trên máy chủ hai lệnh:
  > - `sudo sysctl -w vm.max_map_count=262144`: đổi ngay, mất khi khởi động lại.
  > - `echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf`: ghi cố định.
  >
  > Trong dự án, `scripts/deploy.sh` kiểm tra giá trị này trước tiên và dừng với mã lỗi nếu nhỏ hơn 262144. Trên Docker Desktop, script gợi ý đặt trong WSL bằng `wsl -d docker-desktop sysctl -w vm.max_map_count=262144`. Runbook ghi thêm: VPS loại OpenVZ hoặc LXC là container, không cho đổi giá trị này, nên phải chọn VPS loại KVM. Giai đoạn A0 của `vps-deploy.sh` kiểm tra điều này.

- [ ] Trên VPS: thêm swap 4 GB; giới hạn log container `max-size 50m`, `max-file 3`, đặt trong `/etc/docker/daemon.json` (bước A5), không nằm trong tệp compose.

  **Giải thích:**
  > Trên VPS có hai thiết lập phòng ngừa cho đợt chạy dài ngày.
  >
  > Thứ nhất, swap 4 GB. Swap là vùng đĩa dùng làm RAM dự phòng khi RAM gần đầy. Nó chậm hơn RAM, nhưng giảm nguy cơ hệ điều hành phải giết tiến trình vì hết bộ nhớ. VPS chỉ có khoảng 8 GB RAM (7949 MB) cho cả stack và các endpoint. Swap được tạo bằng `fallocate`, `mkswap`, `swapon` và ghi vào `/etc/fstab` để còn sau khi khởi động lại.
  >
  > Thứ hai, giới hạn log container: `max-size 50m`, `max-file 3`. Driver `json-file` mặc định của Docker ghi log container ra đĩa mà không xoay vòng. Chạy nhiều tuần thì đĩa sẽ đầy. Với giới hạn này, mỗi container giữ tối đa 3 tệp log, mỗi tệp 50 MB. Thiết lập nằm trong `/etc/docker/daemon.json`, không nằm trong `docker-compose.yml`.
  >
  > Điểm dễ nhầm: runbook (bước A5) dùng `tee`, lệnh này ghi đè `daemon.json` cũ. Giai đoạn A của `vps-deploy.sh` thì gộp vào tệp có sẵn và sao lưu trước khi sửa. Cũng nên phân biệt: sự cố đĩa đầy ngày 18/10/2026 do dữ liệu CVE của Vulnerability Detector, không do log container.

- [ ] `deploy.sh` gồm sinh chứng chỉ, `compose up` và `securityadmin.sh`. Thiếu `securityadmin.sh` thì mọi request trả 503 "Security not initialized".

  **Giải thích:**
  > `scripts/deploy.sh` dựng stack bằng một lệnh. Các bước theo thứ tự:
  > - Kiểm tra có lệnh `docker` và `vm.max_map_count` từ 262144 trở lên.
  > - Sinh chứng chỉ TLS bằng `generate-certs.yml`. Đã có `root-ca.pem` thì bỏ qua. TLS là giao thức mã hoá kết nối giữa các thành phần.
  > - `docker compose up -d` trong `docker/single-node/`.
  > - Chờ Indexer trả lời (tối đa 30 lần × 10 giây), rồi chạy `securityadmin.sh` trong container Indexer.
  > - Khởi động lại manager và correlator để chúng kết nối lại Indexer.
  > - Chờ Dashboard trả 200 hoặc 302 (tối đa 60 lần × 10 giây).
  >
  > Bước `securityadmin.sh` là bước hay bị quên. Plugin bảo mật của OpenSearch lưu người dùng và quyền trong một chỉ mục riêng (`.opendistro_security`). Lần đầu chỉ mục này chưa có. Khi đó mọi request trả HTTP 503 “OpenSearch Security not initialized” và không đăng nhập được Dashboard. `securityadmin.sh` nạp cấu hình bảo mật vào chỉ mục đó. Các cờ chính: `-cd` là thư mục cấu hình, `-cacert`, `-cert`, `-key` là chứng chỉ admin. Chạy lại nhiều lần vẫn an toàn, vì nó chỉ ghi đè cùng nội dung.
  >
  > Đây là sự cố số 1 trong Bảng 3.4: script có sẵn trong image không dùng được với bản Docker, nên đồ án đưa bước này vào `deploy.sh`.

- [ ] Mount qua `/wazuh-config-mount/` vì `/var/ossec/etc` là named volume; bind-mount tệp vào trong volume đó làm manager chết với lỗi `ar.conf`.

  **Giải thích:**
  > Hai khái niệm cần phân biệt. **Named volume** là vùng lưu trữ do Docker quản lý, còn nguyên khi container bị tạo lại. **Bind mount** là gắn một tệp hoặc thư mục của máy chủ vào trong container.
  >
  > Trong `docker-compose.yml`, `/var/ossec/etc` của manager là named volume `wazuh_etc`. Lần đầu volume còn rỗng, Docker chép nội dung gốc của image vào. Nếu bind-mount một tệp (ví dụ `local_rules.xml`) thẳng vào bên trong `/var/ossec/etc`, Docker phải tạo sẵn thư mục cho điểm mount. Volume khi đó bị coi là “đã có dữ liệu”, nên Docker không chép nội dung gốc. Các tệp như `etc/shared/ar.conf` bị thiếu, và manager dừng với lỗi `Could not open file 'etc/shared/ar.conf'`. Đây là sự cố số 2 trong Bảng 3.4.
  >
  > Cách sửa: mount vào thư mục trung gian `/wazuh-config-mount/`. Lúc container khởi động, script `/etc/cont-init.d/0-wazuh-init` chạy `cp -r /wazuh-config-mount/* /var/ossec`, nên tệp được chép đúng chỗ. Các tệp mount theo cách này: `ossec.conf`, `api.yaml`, `local_decoder.xml`, `local_rules.xml`, tất cả ở chế độ chỉ đọc.
  >
  > Hệ quả khi vận hành: sửa tệp trong `custom/` xong phải khởi động lại container manager để tệp được chép lại. Thông báo của `negative_rule_test.sh` hướng dẫn đúng lệnh `docker compose ... restart wazuh.manager`.

- [ ] Bảng 3.2: `remote`, `auth`, `log_alert_level 3`, email tắt, syscheck 43200 giây + realtime, rootcheck, sca, vulnerability-detection tắt, active-response.

  **Giải thích:**
  > Bảng 3.2 tóm tắt các mục chính trong `ossec.conf` của manager:
  > - `<remote>` secure: TCP 1514, kênh nhận sự kiện mã hoá từ agent.
  > - `<remote>` syslog: UDP 514, chỉ nhận từ 3 dải mạng riêng. Khi áp dụng thật cần thu hẹp theo LAN.
  > - `<auth>`: cổng 1515 để đăng ký agent. Lab không dùng mật khẩu; VPS bật mật khẩu qua `ossec.vps.conf`.
  > - `log_alert_level 3`: sự kiện từ level 3 trở lên mới ghi thành alert. Vì vậy luật gốc 100200 đặt level 2 để không sinh alert.
  > - `email_notification no`: chưa gửi email.
  > - `syscheck` (FIM): quét toàn bộ mỗi 43200 giây (12 giờ), cộng realtime trên `/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/boot`. Realtime nghĩa là báo ngay khi tệp đổi, không chờ lần quét.
  > - `rootcheck`, `sca`: chu kỳ 43200 giây. Rootcheck dò rootkit; SCA đánh giá cấu hình an toàn.
  > - `vulnerability-detection enabled=no`: tắt ngày 18/10/2026 trên VPS vì dữ liệu CVE làm đầy đĩa.
  > - `<active-response>`: `firewall-drop` chặn IP 600 giây. Luật 100120 chạy tại máy sinh log (`local`), luật 100220 chạy trên mọi agent (`all`).
  >
  > Hội đồng hay hỏi về `log_alert_level` và vì sao tắt Vulnerability Detector. Hãy chuẩn bị hai câu đó.

- [ ] Cài agent Linux (`dpkg` với 3 biến môi trường) và Windows (`msiexec`); kiểm tra bằng `agent_control -l`.

  **Giải thích:**
  > Agent là chương trình nhỏ cài trên mỗi máy cần giám sát. Nó đọc log, theo dõi tệp, rồi gửi sự kiện về manager qua cổng 1514.
  >
  > Máy Linux: cài gói `.deb` bằng `dpkg -i` kèm ba biến môi trường. `WAZUH_MANAGER` là địa chỉ manager, `WAZUH_AGENT_NAME` là tên máy, `WAZUH_AGENT_GROUP` là nhóm. Gói cài đọc ba biến này và ghi thẳng vào `ossec.conf`, nên không phải sửa tay. Sau đó bật dịch vụ bằng `systemctl enable --now wazuh-agent`.
  >
  > Máy Windows: chạy `msiexec.exe /i wazuh-agent-4.9.2-1.msi /q` với cùng ba tham số. `/q` nghĩa là cài im lặng, không hiện giao diện. Sau đó `NET START WazuhSvc`.
  >
  > Kiểm tra trên manager bằng `agent_control -l`. Mỗi máy phải ở trạng thái `Active`.
  >
  > Trong lab, ba container Ubuntu `erp01`, `fs01`, `pc01` cài agent bằng gói `.deb` mount sẵn, không cần Internet. Trên VPS, agent đăng ký có mật khẩu (`authd.pass`). Hai máy cần thêm cấu hình riêng. `erp01` thêm khối đọc `/var/log/erpapp/app.log`. `erp01` và `fs01` bật FIM realtime cho `/etc/erpapp`. Không lên `Active` thì xem `tail /var/ossec/logs/ossec.log` trong máy đó.


### Kiểm thử luật và sự cố đã gặp

- [ ] `wazuh-logtest` là analysisd chạy tương tác, không cần agent hay Indexer.

  **Giải thích:**
  > `wazuh-logtest` là phiên bản tương tác của chính bộ phân tích `wazuh-analysisd`. Bạn đưa vào một dòng log, nó in ra cách dòng đó được xử lý. Nó chạy trong container manager, không cần agent, không cần Indexer, và không ghi alert nào.
  >
  > Lệnh dùng trong dự án:
  > `printf '<dong log>' | docker exec -i siem-raw-wazuh.manager-1 /var/ossec/bin/wazuh-logtest`
  >
  > Kết quả đi theo ba giai đoạn xử lý một dòng log (mục 1.5.2): tiền giải mã, giải mã (decoder nào khớp, bóc ra trường nào), rồi so luật (luật nào khớp, ID và level bao nhiêu). Khi đọc, bạn kiểm tra hai điều: các trường như `srcip`, `dstuser` có được bóc đúng không, và ID luật có đúng kỳ vọng không.
  >
  > Vì sao công cụ này quan trọng: một luật viết sai hầu như không báo lỗi. Nó hoặc im lặng, hoặc khớp nhầm sang sự kiện khác. Chỉ thử từng dòng mới thấy. Hai script kiểm thử của dự án đều gọi `wazuh-logtest` bên dưới. Nếu hội đồng hỏi làm sao biết luật chạy đúng, bạn kể lần lượt: `wazuh-logtest`, kiểm thử hồi quy, kiểm thử âm tính, rồi các lần chạy kịch bản tấn công.

- [ ] `test_rules.sh` là kiểm thử hồi quy; `negative_rule_test.sh` là kiểm thử âm tính (những dòng không được khớp), thoát mã 1 khi sai nên đưa được vào CI.

  **Giải thích:**
  > Dự án có hai script kiểm thử luật, đều dùng `wazuh-logtest`.
  >
  > `scripts/test_rules.sh` là kiểm thử hồi quy. Kiểm thử hồi quy nghĩa là chạy lại những ca từng gây lỗi, để chắc lỗi cũ không quay lại sau khi sửa luật. Script đưa vào các log hợp lệ và các dòng từng làm lộ lỗi, ví dụ `result=NOTOK` hay `rows=00012`. Kỳ vọng ghi trong chú thích, người chạy phải tự so bằng mắt. Cách này bắt được lỗi “luật không kích hoạt”, nhưng dễ sót lỗi “luật kích hoạt nhầm”.
  >
  > `scripts/negative_rule_test.sh` là kiểm thử âm tính. Nó khai báo kỳ vọng thành dữ liệu: `MUST` là dòng này phải ra luật X, `MUST_NOT` là dòng này tuyệt đối không được ra luật X. Script tự so và thoát với mã 1 nếu có ca sai. Nhờ vậy có thể đưa vào CI. CI (Continuous Integration) là quy trình tự chạy kiểm thử mỗi khi có thay đổi mã.
  >
  > Kết quả: ngày 20/11/2026 đạt 18/18. Tối Chủ nhật 22/11 chỉ đạt 17/18. Nguyên nhân là chính bài kiểm thử phụ thuộc giờ: ngoài giờ, đăng nhập thành công mang 100123 chứ không mang 100110. Sau khi sửa để coi 100110, 100122, 100123 đều là đăng nhập thành công, kết quả lại 18/18.

- [ ] Mười lăm vấn đề ở Bảng 3.4: thuộc cả hiện tượng, nguyên nhân, cách sửa. Ít nhất kể trôi được các lỗi 3, 4, 6, 7, 8, 9, 13.

  **Giải thích:**
  > Bảng 3.4 ghi 15 vấn đề, mỗi vấn đề có hiện tượng, nguyên nhân và cách sửa. Bảy vấn đề cần kể trôi chảy:
  > - **Số 3**: chỉ decoder con đầu tiên hoạt động. Nguyên nhân: decoder con thiếu `<prematch>`. Sửa: thêm `<prematch>` cho từng decoder con.
  > - **Số 4**: luật quét cổng 100220 không kích hoạt. Nguyên nhân: sự kiện của luật level 0 không được lưu để đếm tần suất. Sửa: đặt luật gốc 100200 level 2, vẫn dưới `log_alert_level` 3 nên không sinh alert.
  > - **Số 6**: `NOTOK`, `TOKEN_EXPIRED` bị coi là đăng nhập thành công. Nguyên nhân: so khớp không neo là so khớp chuỗi con. Sửa: neo `^OK$`, `^FAILED$`.
  > - **Số 7**: `rows=00012` bị báo xuất hàng loạt. Nguyên nhân: `os_regex` không hiểu lớp ký tự `[1-9]`, regex cũ chỉ đếm chữ số. Sửa: `type="pcre2"` với `^[1-9][0-9]{4,}$`.
  > - **Số 8**: 469 cảnh báo đăng nhập ngoài giờ sai. Nguyên nhân: `<time>` và `<weekday>` so theo UTC. Sửa: trừ 7 giờ; ngày thường báo ngoài khung 00:30–10:30 UTC, cuối tuần báo cả ngày.
  > - **Số 9**: 100101 khớp nhầm log đăng nhập hợp lệ. Nguyên nhân: luật anh em được thử theo level giảm dần. Sửa: đặt 100101 level thấp hơn 100110.
  > - **Số 13**: đĩa VPS đầy 100% ngày 18/10/2026. Nguyên nhân: dữ liệu CVE của Vulnerability Detector khoảng 19 GB. Sửa: tắt nó, dọn đĩa về 44%, đặt lại mốc đo FP.
  >
  > Mẹo nhớ: ba nhóm decoder và đếm tần suất (3, 4, 9), ba nhóm so khớp và thời gian (6, 7, 8), một nhóm hạ tầng (13).

- [ ] Dashboard sinh bằng `build_dashboard.py`; hai lỗi khi import: 422 do `migrationVersion`, và bảng mất cột tên do dùng schema `segment` thay vì `bucket`.

  **Giải thích:**
  > Dashboard tương quan không vẽ tay. Script `dashboards/build_dashboard.py` sinh tệp `siem-correlated-dashboard.ndjson`. Tệp này chứa các saved object: index pattern, các biểu đồ, bảng và dashboard. Saved object là đối tượng đã lưu của OpenSearch Dashboards. Sau đó nhập tệp qua Dashboards Management, chọn Saved objects, rồi Import. Tên dashboard là “SIEM-raw - Alert tương quan” (Hình 3.3).
  >
  > Trên VPS, bước nhập bị bỏ sót khi triển khai ngày 18/10 và chỉ làm ngày 20/11/2026. Lúc đó gặp hai lỗi:
  > - Lỗi 422 “belongs to a more recent version [7.10.0]”. Script ghi `migrationVersion` 7.10.0, cao hơn mức OpenSearch Dashboards 2.13 biết (7.9.3). `migrationVersion` là số phiên bản định dạng của đối tượng. Sửa: bỏ `migrationVersion` của dashboard và visualization.
  > - Bảng top luật và top đối tượng chỉ hiện cột Count, mất cột tên. Phép tổng hợp `terms` của bảng khai báo schema `segment`, vốn dành cho biểu đồ. Sửa: dùng schema `bucket` (Split rows).
  >
  > Hai lỗi này là số 14 và 15 trong Bảng 3.4. Cả hai được sửa trong `build_dashboard.py`, nên lần sinh sau không lặp lại.


### VPS và vận hành

- [ ] `docker-compose.vps.yml` (bật qua `COMPOSE_FILE`) bind cổng quản trị và 514 vào `127.0.0.1`, truy cập qua SSH tunnel. Không dùng UFW vì Docker tự chèn chain iptables đi trước UFW.

  **Giải thích:**
  > Tệp `docker-compose.yml` publish cổng ra mọi địa chỉ (`0.0.0.0`). Trên laptop thì tiện. Trên VPS có IP công khai thì nguy hiểm, vì Indexer và Dashboard sẽ phơi ra Internet.
  >
  > Lớp ghi đè `docker-compose.vps.yml` sửa việc này. Nó được bật bằng dòng `COMPOSE_FILE=docker-compose.yml:docker-compose.vps.yml` trong `.env`, nên mọi lệnh `docker compose`, kể cả trong `deploy.sh`, tự nạp cả hai tệp. Thẻ `!override` thay hẳn danh sách cổng và cần Docker Compose từ 2.24.4. Kết quả:
  > - 9200 (Indexer), 443 (Dashboard), 55500 (API), 514/udp (syslog): chỉ bind `127.0.0.1`.
  > - 1514, 1515: vẫn mở, nhưng firewall của nhà cung cấp chỉ mở khi có agent ở xa.
  > Lớp này cũng thay `ossec.conf` bằng `ossec.vps.conf` có bật mật khẩu đăng ký agent.
  >
  > Vì sao không dùng UFW: Docker publish cổng bằng chain iptables riêng tên `DOCKER`, chain này được xét trước luật của UFW. Vì vậy `ufw deny 9200` không chặn được cổng Docker đã publish. iptables là bộ lọc gói tin của nhân Linux; UFW là công cụ cấu hình iptables đơn giản.
  >
  > Giai đoạn C của `vps-deploy.sh` kiểm tra cổng bằng `ss` và dừng ngay nếu cổng quản trị lộ ra ngoài. Lưu ý thêm: bind `127.0.0.1` chỉ chặn từ Internet. Container cùng mạng Docker vẫn gọi được API, nên vẫn phải đổi mật khẩu mặc định.

- [ ] Các giai đoạn A đến H rồi K (không có I, J) và nhật ký ngày 18/10 (Bảng 3.6): 20:19 đĩa đầy 100%, 20:40:10 đặt lại mốc bắt đầu cửa sổ đo FP.

  **Giải thích:**
  > Việc triển khai VPS làm theo `docs/runbook-deploy.md`, chia thành các giai đoạn: A chuẩn bị VPS, B lấy mã và cấu hình riêng VPS, C dựng stack, D đổi mật khẩu mặc định, E endpoint và agent, F dashboard, G và H kiểm thử chấp nhận và bật giám sát sức khoẻ, K kết thúc đợt đo. Không có giai đoạn I và J. Mỗi mốc được ghi vào `data/results/deploy-log.md`.
  >
  > Bảng 3.6, ngày 18/10/2026 (giờ Việt Nam):
  > - 16:06:05, B1: commit triển khai `5bd79f1`.
  > - 16:20:35, D: đổi mật khẩu admin.
  > - 16:40:54, G5: kết thúc kịch bản tấn công cuối. Mốc dự kiến bắt đầu cửa sổ FP là 18:40:54, tức 2 giờ sau. 2 giờ bằng cửa sổ dài nhất (7200 giây của `privilege_then_config_change`), để alert tấn công trượt hết khỏi mọi cửa sổ luật.
  > - 17:14:40, H1: bật cron `health_snapshot.sh`, 30 phút một lần.
  > - 20:19:30: đĩa đầy 100% do `vd_updater` khoảng 19 GB; tắt Vulnerability Detector.
  > - 20:40:10: đặt lại mốc bắt đầu cửa sổ FP. Mốc 18:40 bị loại vì hệ thống không sạch trong lúc đĩa đầy.
  >
  > Cửa sổ FP kéo dài tới 18/11/2026 11:01:59, tổng 734,36 giờ. Hội đồng có thể hỏi vì sao không tính từ 18:40. Câu trả lời: để số liệu FP không bị nhiễm bởi giai đoạn hệ thống lỗi.

- [ ] `health_snapshot.sh` chạy 30 phút một lần; xử lý ngay khi số agent Active giảm, `app_logger=0`, heap > 85%, đĩa > 80% hoặc số lần khởi động lại tăng.

  **Giải thích:**
  > `scripts/health_snapshot.sh` chụp một dòng trạng thái hệ thống và nối vào `data/results/health.log`. Cron chạy nó 30 phút một lần (`*/30`). Cron là bộ lập lịch chạy lệnh định kỳ của Linux. Mỗi dòng có dạng `khoá=giá trị`:
  > - `ts`: thời điểm; `disk`: phần trăm đĩa đã dùng; `mem_mb`: RAM đã dùng trên tổng.
  > - `heap_pct`: phần trăm heap của Indexer. Heap là vùng bộ nhớ của Java.
  > - `agents_active`: số agent `Active`.
  > - `app_logger`: số tiến trình sinh log nền đang chạy trong `erp01`.
  > - `alerts`, `correlated`: tổng alert lớp 1–2 và lớp 3.
  > - `containers`: tên, trạng thái và số lần khởi động lại của từng container.
  >
  > Script chỉ ghi số liệu, không tự cảnh báo. Người vận hành đọc `tail -3 data/results/health.log` mỗi ngày và xử lý ngay khi:
  > - `agents_active` giảm;
  > - `app_logger=0`: log nền đã chết, khoảng đó không được tính vào ngày đo FP;
  > - heap trên 85%;
  > - đĩa trên 80%;
  > - số lần khởi động lại tăng so với hôm trước.
  >
  > Chuỗi số liệu này là bằng chứng cho kết quả “30,8 ngày không gián đoạn, không container nào khởi động lại” ở Chương 4. `scripts/plot_health.py` vẽ nó thành biểu đồ.

- [ ] Việc làm sau 20/11: sửa tzdata; iptables và `NET_ADMIN`; FIM realtime trên erp01; luật 100300; `vps-deploy.sh` kiểm tra giờ +07, iptables và `ossec.vps.conf` khớp `ossec.conf`; `scripts/demo_tan_cong.sh`.

  **Giải thích:**
  > Sau ngày 20/11/2026, dự án làm thêm một loạt sửa chữa:
  > - **tzdata**: image endpoint thiếu gói múi giờ, nên biến `TZ` bị bỏ qua và đồng hồ chạy theo UTC. Log nền “giờ hành chính” lệch 7 tiếng. Sửa ngày 22/11 lúc 20:45, build lại `erp01`, `fs01`, `pc01`.
  > - **iptables và `NET_ADMIN`**: trước đó `firewall-drop` kích hoạt nhưng không chặn được vì thiếu iptables. Đã cài iptables và cấp quyền `NET_ADMIN`, quyền này chỉ sửa bảng lọc trong mạng riêng của container. Luật 100120 chạy `local`, 100220 chạy `all`, thêm `white_list` cho IP hạ tầng. Đã kiểm chứng chặn và tự gỡ sau 600 giây.
  > - **FIM realtime `/etc/erpapp` trên `erp01`**: cần cho `privilege_then_config_change` vì luật ghép theo `agent.name`.
  > - **Luật 100300**: level 0, nằm dưới luật 510, bỏ cảnh báo rootcheck trojan giả trên `/bin/diff` và `/usr/bin/diff`.
  > - **`vps-deploy.sh` thêm kiểm tra**: giai đoạn E kiểm tra từng endpoint có `date +%z` bằng `+0700` và có `iptables -V`. Giai đoạn B kiểm tra `ossec.vps.conf` khớp `ossec.conf`, chỉ khác dòng `use_password`. Lý do: manager trên VPS đọc `ossec.vps.conf`; sửa `ossec.conf` mà quên sinh lại thì manager vẫn chạy bản cũ (đã gặp ngày 22/11).
  > - **`scripts/demo_tan_cong.sh`**: demo tự động gồm Recall qua `erp01`, tấn công SSH thật vào `fs01` và active response. Cron chạy nó lúc 09:00 ngày 26/11/2026, Recall đạt 7/7.


### Tự kiểm tra

- [ ] Dựng lại toàn bộ trên một máy mới thì làm những bước gì, theo thứ tự nào? *(Gợi ý: Mục 3.2 – 3.5 và `docs/runbook-deploy.md`.)*

  <details><summary>Trả lời mẫu</summary>

  > Tôi làm theo thứ tự: chuẩn bị nhân máy chủ, dựng stack, đổi mật khẩu, cài agent, nhập dashboard, kiểm thử, rồi bật giám sát.
  > - Đặt `vm.max_map_count=262144` và ghi cố định. Trên VPS thêm swap 4 GB, giới hạn log Docker, đồng bộ giờ.
  > - Lấy mã nguồn. Trên VPS thêm `COMPOSE_FILE` vào `.env`, sinh `ossec.vps.conf` và `authd.pass`, tải gói agent.
  > - Chạy `bash scripts/deploy.sh`: sinh chứng chỉ, `compose up`, `securityadmin.sh`, khởi động lại manager và correlator.
  > - Kiểm tra 4 container chạy, cổng quản trị chỉ ở `127.0.0.1`, log correlator có “Vong quet xong”.
  > - Đổi mật khẩu mặc định.
  > - Cài agent, kiểm tra `agent_control -l` thấy `Active`.
  > - Nhập dashboard.
  > - Chạy `test_rules.sh`, `negative_rule_test.sh`, unit test, đo Recall.
  > - Bật cron `health_snapshot.sh`.
  >
  > Bước nhân máy phải đi trước, vì thiếu nó Indexer không chạy. Trên VPS, `vps-deploy.sh` chạy lần lượt `pre`, A, B, C, D, E, G, H (mục 3.2–3.5, `docs/runbook-deploy.md`).

  </details>

- [ ] Muốn xem dashboard trên VPS từ laptop thì làm thế nào? *(Gợi ý: Hình 3.4.)*

  <details><summary>Trả lời mẫu</summary>

  > Tôi mở một SSH tunnel từ laptop tới VPS, rồi mở Dashboard qua cổng cục bộ trên laptop.
  >
  > Lệnh chạy trên laptop, giữ cửa sổ này mở suốt phiên làm việc:
  > `ssh -N -L 8443:127.0.0.1:443 user@<IP-VPS>`
  >
  > `-L 8443:127.0.0.1:443` nghĩa là mọi kết nối tới cổng 8443 của laptop được chuyển qua kênh SSH đã mã hoá, rồi đi tới `127.0.0.1:443` ngay trên VPS, nơi Dashboard đang nghe. `-N` nghĩa là chỉ chuyển tiếp, không chạy lệnh nào trên VPS. Sau đó mở `https://localhost:8443`, bỏ qua cảnh báo chứng chỉ tự ký và đăng nhập `admin`. Cần Indexer thì thêm `-L 9200:127.0.0.1:9200`.
  >
  > Phải làm vậy vì trên VPS, Dashboard chỉ bind `127.0.0.1`, nên Internet không gọi thẳng được. Firewall nhà cung cấp chỉ mở cổng 22 cho SSH (Hình 3.4, runbook giai đoạn F).

  </details>


---

## Tầng 7. Xác thực và phân quyền

*Hai nghĩa, hội đồng có thể hỏi cả hai: (a) ai được vào SIEM và được làm gì; (b) SIEM giám sát đăng nhập, cấp quyền của người dùng doanh nghiệp ra sao.*

Tầng này nói về hai việc gần nhau nhưng khác nhau. **Xác thực** (authentication) là chứng minh bạn là ai, ví dụ nhập đúng mật khẩu. **Phân quyền** (authorization) là quyết định bạn được làm gì sau khi đã vào, ví dụ chỉ được đọc hay được xoá. Giống toà nhà văn phòng: bảo vệ kiểm thẻ ở cổng là xác thực, thẻ mở được phòng nào là phân quyền.

Hội đồng có thể hỏi theo hai hướng. Hướng (b): SIEM phát hiện đăng nhập bất thường và cấp quyền trái phép trong doanh nghiệp bằng luật nào. Hướng (a): chính SIEM tự bảo vệ ra sao, mỗi kênh xác thực bằng gì, tài khoản nào có quyền gì.

Đọc xong, bạn phải kể được từng kênh xác thực bằng gì, chỉ ra tài khoản đang thừa quyền, và kể lại lỗ hổng mật khẩu mặc định đã sửa ngày 01/12/2026.

**Đọc gì:**

- Báo cáo mục 2.3.1, 2.9, 3.3, 3.9.1 (Bảng 3.5); Kết luận: hạn chế "correlator dùng tài khoản quản trị" và kiến nghị 1–3
- `docker/single-node/docker-compose.yml` (các biến `*_USERNAME`, `*_PASSWORD`, `*_SSL_*`); `.env` chỉ xem tên biến
- `config/wazuh_indexer/internal_users.yml`, `config/wazuh_indexer/wazuh.indexer.yml` (`authcz.admin_dn`)
- `config/wazuh_dashboard/wazuh.yml`, `config/wazuh_dashboard/opensearch_dashboards.yml`
- `config/wazuh_manager/ossec.conf` (khối `<auth>`), `config/wazuh_manager/api.yaml`, `generate-certs.yml`, `config/certs.yml`
- `docs/runbook-deploy.md` giai đoạn D và bước E2

### (b) SIEM giám sát xác thực và phân quyền

- [ ] Xác thực trên log ERP: 100110 / 100111 (thành công / thất bại), 100120 dò mật khẩu, 100121 rải mật khẩu, 100122 / 100123 đăng nhập ngoài giờ.

  **Giải thích:**
  > Ứng dụng ERP ghi mỗi lần đăng nhập vào `/var/log/erpapp/app.log`. Decoder tự viết bóc tách dòng log thành các trường, trong đó `dstuser` là tài khoản đăng nhập và `srcip` là IP nguồn. Sau đó các luật tự viết trong `local_rules.xml` xếp loại sự kiện:
  > - `100110` (level 3): đăng nhập thành công.
  > - `100111` (level 5): đăng nhập thất bại.
  > - `100120` (level 10, T1110): dò mật khẩu (brute force), tức 6 lần thất bại trong 120 giây, cùng IP, cùng tài khoản.
  > - `100121` (level 10, T1110.003): rải mật khẩu (password spraying), tức 8 lần thất bại trong 300 giây từ một IP lên nhiều tài khoản. Kẻ tấn công thử ít mật khẩu phổ biến trên nhiều tài khoản để né ngưỡng khoá tài khoản.
  > - `100122` / `100123` (level 6, T1078): đăng nhập thành công ngoài giờ, ngày thường và cuối tuần.
  >
  > Điểm dễ nhầm: `100122` và `100123` là luật con của `100110`. Khi luật con khớp, Wazuh chỉ ghi alert của luật con. Vì vậy luật tương quan phải coi cả ba ID là đăng nhập thành công. Thiếu điều này từng gây 3 FN ở lần đo 1 và đã sửa ngày 20/11/2026 (mục 4.3).
  >
  > Khung giờ trong thẻ `<time>` của `100122` viết theo UTC (`10:30 - 00:30`, tức 17:30 đến 07:30 giờ Việt Nam), vì Wazuh so `<time>` theo UTC (Bảng 2.5, chú thích trong `docker-compose.yml`).

- [ ] Xác thực trên SSH bằng luật có sẵn của Wazuh (5710, 5715, 5760, 40112), tự gắn T1110.001, T1021.004; luật tương quan `brute_force_then_success`, `impossible_travel`, `account_takeover_to_exfil`.

  **Giải thích:**
  > SSH là giao thức đăng nhập từ xa vào máy Linux. Với SSH, đồ án không viết luật mới mà dùng luật có sẵn của Wazuh. Agent đọc log của `sshd`, rồi manager khớp các luật như:
  > - `5710`: thử đăng nhập bằng tài khoản không tồn tại;
  > - `5715`: đăng nhập SSH thành công;
  > - `5760`: đăng nhập SSH thất bại;
  > - `40112`: nhiều lần thất bại rồi thành công.
  >
  > Luật có sẵn tự gắn mã MITRE ATT&CK: T1110.001 (đoán mật khẩu) và T1021.004 (dùng dịch vụ từ xa SSH). Ngày 22/11/2026, `full-attack.sh` từ container attacker tấn công SSH thật vào `fs01` và sinh alert từ `5710`, `5760`, `40112` cùng nhiều luật khác (mục 4.2).
  >
  > Lớp tương quan ghép các sự kiện đăng nhập thành chuỗi:
  > - `brute_force_then_success` (critical, 30 phút, khoá `data.srcip`): dò mật khẩu rồi đăng nhập thành công. Bộ lọc nhận cả `5710`, `5715`, `40112`. Ngày 22/11 luật này bắn với đối tượng là IP của attacker.
  > - `impossible_travel` (high, 15 phút, khoá `data.dstuser`): một tài khoản đăng nhập thành công từ 3 IP trở lên. Luật đếm số IP khác nhau, không dùng vị trí địa lý.
  > - `account_takeover_to_exfil` (critical, 1 giờ): thất bại ít nhất 3 lần, rồi thành công, rồi xuất dữ liệu. Luật này chỉ dùng ID của ERP.
  >
  > Chú thích trong `smb_attack_chain.yml` ghi rằng với SSH thật, `5715` không phát mà `40112` phát, nên `40112` được đưa vào bộ lọc.

- [ ] Phân quyền: 100140 cấp quyền (T1078), 100141 cấp quyền admin (T1098 và T1078); sudo 5402 / 5403 (T1548.003); chuỗi `privilege_then_config_change`.

  **Giải thích:**
  > Phân quyền trong doanh nghiệp là việc ai được cấp vai trò gì. Kẻ tấn công thường tự nâng quyền cho tài khoản đã chiếm để làm được nhiều hơn và giữ chỗ lâu dài. SIEM theo dõi việc này ở hai nơi.
  >
  > Trên ERP: luật `100140` (level 8) bắt mọi sự kiện cấp quyền (`erp.action` là `grant`). Luật con `100141` (level 12) bắt riêng trường hợp vai trò được cấp là `admin` hoặc `superadmin`. Trong `local_rules.xml`, cả hai gắn T1078 (dùng tài khoản hợp lệ); riêng `100141` gắn thêm T1098 (thao túng tài khoản).
  >
  > Trên Linux: sudo là lệnh cho người dùng thường chạy lệnh với quyền root. Luật có sẵn `5402` (sudo lên root thành công) và `5403` (người dùng chạy sudo lần đầu) được Wazuh tự gắn T1548.003 (lạm dụng sudo).
  >
  > Luật tương quan `privilege_then_config_change` (high, cửa sổ 2 giờ, khoá `agent.name`) ghép hai bước trên cùng một máy: có sự kiện cấp quyền (`100140`, `100141`, `5402`, `5403`) rồi có tệp bị sửa do FIM ghi nhận (nhóm `syscheck`). FIM (File Integrity Monitoring) là chức năng theo dõi tệp bị thay đổi.
  >
  > Kịch bản `priv-config` chạy đúng chuỗi này: ERP cấp quyền admin (`100141`), tài khoản `ketoan1` dùng sudo lên root (`5402`), rồi `/etc/erpapp/config.conf` bị sửa (FIM, luật `550`) (mục 4.2).


### (a) Mỗi kênh trong hệ thống xác thực bằng gì

- [ ] Agent đăng ký qua authd cổng 1515: lab `use_password=no` (ai tới được 1515 cũng đăng ký được), VPS `use_password=yes` với `authd.pass`. `ssl_verify_host=no`, `use_source_ip=no`: chưa xác thực agent bằng chứng chỉ.

  **Giải thích:**
  > Đăng ký (enrollment) là lần đầu agent làm quen với manager để nhận khoá riêng. Dịch vụ `authd` của manager nghe ở cổng 1515/tcp. Cấu hình nằm trong khối `<auth>` của `ossec.conf`.
  >
  > Trong lab, `use_password` là `no`. Ai kết nối tới được cổng 1515 cũng đăng ký được một agent, kể cả máy lạ. Trên VPS, bước B4 sinh `ossec.vps.conf` giống hệt `ossec.conf` nhưng `use_password` là `yes`, và sinh `authd.pass` chứa mật khẩu đăng ký ngẫu nhiên bằng `openssl rand -hex 16`. Lớp `docker-compose.vps.yml` mount hai tệp này vào manager. Agent phải gửi đúng mật khẩu mới được cấp khoá. Cả hai tệp nằm trong `.gitignore`.
  >
  > Các tham số còn lại cho thấy giới hạn:
  > - `ssl_verify_host=no`: manager không kiểm chứng chỉ của agent. Chứng chỉ là “giấy tờ tuỳ thân” số do một CA (đơn vị cấp chứng chỉ) ký.
  > - `use_source_ip=no`: khoá cấp ra không gắn với IP của agent.
  > - `purge=yes`: xoá agent thì xoá luôn khoá của nó.
  >
  > Vì vậy mật khẩu đăng ký là lớp xác thực duy nhất ở bước này. Trên VPS, cổng 1514 và 1515 vẫn bind `0.0.0.0` để agent ở xa kết nối được (Bảng 3.5), nên mật khẩu này là bắt buộc.

- [ ] Agent gửi log qua 1514: mỗi agent có khoá riêng trong `client.keys`, sự kiện được mã hoá bằng khoá đó. Lộ khoá một agent thì giả được agent đó.

  **Giải thích:**
  > Sau khi đăng ký, manager và agent cùng giữ một khoá bí mật dành riêng cho agent đó. Phía manager, các khoá nằm trong tệp `client.keys`, mỗi dòng gồm ID, tên agent, IP và khoá. Phía agent cũng có tệp `client.keys` chứa dòng của chính nó.
  >
  > Khi gửi log qua cổng 1514/tcp (khối `<remote>` có `connection` là `secure`), agent mã hoá sự kiện bằng khoá riêng. Manager giải mã bằng khoá tương ứng. Giải mã được nghĩa là bên gửi giữ đúng khoá, nên khoá vừa giữ bí mật nội dung vừa xác thực agent. Đây là khoá đối xứng: hai bên dùng chung một khoá, giống hai người giữ hai chiếc chìa của cùng một ổ khoá.
  >
  > Điểm yếu: ai lấy được `client.keys` của một agent thì giả được agent đó và gửi log giả mang tên nó. Vì `use_source_ip=no`, khoá không bị ràng buộc với IP, nên dùng được từ máy khác. Lộ khoá của một agent không làm lộ khoá của agent khác.
  >
  > Khi nghi lộ khoá, cách xử lý thông thường là xoá agent trên manager rồi đăng ký lại để nhận khoá mới (chưa kiểm chứng trong dự án).

- [ ] Syslog 514/udp không có xác thực; chỉ lọc theo `allowed-ips`, mà IP nguồn của gói UDP giả mạo được.

  **Giải thích:**
  > Syslog là giao thức gửi log dạng văn bản, dùng cho thiết bị không cài được agent như router, switch, firewall, NAS. Manager nhận syslog ở cổng 514/udp, cấu hình trong khối `<remote>` thứ hai của `ossec.conf`.
  >
  > Syslog qua UDP không có xác thực và không mã hoá. UDP là kiểu gửi gói không bắt tay trước, nên bên nhận không có cách chắc chắn biết gói đến từ đâu. Cơ chế lọc duy nhất là `<allowed-ips>`, hiện cho phép ba dải mạng riêng `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`. Kẻ tấn công trong mạng có thể giả IP nguồn của gói UDP, nên vẫn chèn được log giả hoặc gây nhiễu.
  >
  > Cách giảm rủi ro trong đồ án (mục 2.3.2, 2.9):
  > - trên VPS, cổng 514/udp chỉ bind `127.0.0.1`, chỉ chính VPS gửi được (Bảng 3.5);
  > - khi triển khai thật, thu hẹp `allowed-ips` đúng dải LAN và đặt máy chủ SIEM trong vùng mạng quản trị (kiến nghị 2).
  >
  > Lý do vẫn dùng: nhiều thiết bị mạng chỉ biết gửi syslog. Bỏ syslog thì mất hẳn log của chúng. Thiếu xác thực là giới hạn của giao thức, đồ án chấp nhận và khoanh vùng nó.

- [ ] Filebeat (trong manager) vào Indexer bằng tài khoản `admin` + TLS `verification_mode: full` (kiểm cả CA và tên máy).

  **Giải thích:**
  > Filebeat là chương trình nhỏ chạy bên trong container manager. Nó đọc alert manager vừa sinh rồi đẩy sang Indexer (OpenSearch, nơi lưu và tìm kiếm alert) qua `https://wazuh.indexer:9200`.
  >
  > Kênh này xác thực theo hai chiều:
  > - Filebeat chứng minh mình với Indexer bằng tài khoản lấy từ biến `INDEXER_USERNAME` / `INDEXER_PASSWORD` trong `docker-compose.yml`, tức tài khoản `admin`.
  > - Filebeat kiểm Indexer bằng TLS. TLS là lớp mã hoá của HTTPS: máy chủ đưa ra chứng chỉ, máy khách kiểm chứng chỉ đó do CA tin cậy ký. Compose đặt `FILEBEAT_SSL_VERIFICATION_MODE: full` và `SSL_CERTIFICATE_AUTHORITIES: /etc/ssl/root-ca.pem`.
  >
  > `full` nghĩa là kiểm hai việc: chứng chỉ do `root-ca` của dự án ký, và tên máy trong chứng chỉ khớp tên đang gọi. Chứng chỉ của Indexer mang tên `wazuh.indexer`, khớp URL, nên kiểm đạt. Giống kiểm cả con dấu lẫn họ tên trên căn cước.
  >
  > Đây là kênh cấu hình TLS chặt nhất trong hệ thống, và là mốc để so với correlator. Điểm yếu còn lại nằm ở quyền: Filebeat đang dùng `admin` toàn quyền trong khi việc của nó chỉ là ghi alert.

- [ ] Dashboard vào Indexer bằng `kibanaserver` + TLS `verificationMode: certificate` (chỉ kiểm CA); vào Wazuh API bằng `wazuh-wui` (`wazuh.yml`, `run_as: false`). API dùng JWT, `api.yaml` đặt `max_login_attempts: 50`, `block_time: 300`.

  **Giải thích:**
  > Dashboard (giao diện web) gọi hai nơi, mỗi nơi một tài khoản riêng.
  >
  > Gọi Indexer: dùng tài khoản dịch vụ `kibanaserver`, lấy từ biến `DASHBOARD_USERNAME` / `DASHBOARD_PASSWORD` trong compose. Tài khoản dịch vụ là tài khoản cho phần mềm dùng, không cho người. TLS cấu hình trong `opensearch_dashboards.yml`: `opensearch.ssl.verificationMode: certificate`, CA trỏ tới `root-ca.pem`. Chế độ `certificate` chỉ kiểm chứng chỉ do CA tin cậy ký, không kiểm tên máy, nên kém `full` của Filebeat một bậc.
  >
  > Gọi Wazuh API (cổng 55000 trong mạng Docker): dùng tài khoản `wazuh-wui` khai báo trong `wazuh.yml` của dashboard, với `run_as: false`. Theo tài liệu Wazuh, `run_as: false` nghĩa là mọi người đăng nhập dashboard đều gọi API dưới danh nghĩa `wazuh-wui`, quyền API không đổi theo người dùng (chưa kiểm chứng trong dự án).
  >
  > Wazuh API dùng JWT (JSON Web Token). Client gửi tên và mật khẩu tới `/security/user/authenticate`, nhận về một token có chữ ký và có hạn dùng, rồi đính token vào các yêu cầu sau. Giống vé vào cổng: kiểm giấy tờ một lần, sau đó chỉ cần xuất trình vé.
  >
  > `api.yaml` đặt `max_login_attempts: 50` và `block_time: 300`, tức giới hạn số lần đăng nhập sai và chặn IP 300 giây khi vượt ngưỡng. Tệp này còn đặt `max_request_per_minute: 0`, tức tắt giới hạn số yêu cầu mỗi phút; chú thích trong tệp ghi rõ chỉ hợp với lab.

- [ ] Correlator vào Indexer bằng `admin` và `INDEXER_VERIFY_CERTS=false` (không kiểm chứng chỉ).

  **Giải thích:**
  > Correlator là engine tương quan viết bằng Python, chạy trong container `correlator`. Mỗi 60 giây nó đọc alert trong `wazuh-alerts-*` và ghi alert tương quan vào `siem-correlated-*`.
  >
  > Trong `docker-compose.yml`, correlator dùng cùng biến `INDEXER_USERNAME` / `INDEXER_PASSWORD` với Filebeat, tức tài khoản `admin`. Nó đặt `INDEXER_VERIFY_CERTS=false`. Trong mã, `indexer.py` gán giá trị này cho `session.verify` của thư viện `requests`, nên correlator chấp nhận mọi chứng chỉ máy chủ đưa ra.
  >
  > Hệ quả: dữ liệu vẫn được mã hoá bằng TLS, nhưng correlator không biết chắc mình đang nói chuyện với đúng Indexer. Kẻ đứng giữa (man-in-the-middle) trong mạng Docker có thể giả làm Indexer và nhận luôn mật khẩu `admin` mà correlator gửi. Mật khẩu này có toàn quyền.
  >
  > Báo cáo ghi nhận điểm này ở mục 2.9 và bảng hạn chế: “Correlator tắt xác minh chứng chỉ, dùng tài khoản quản trị”, ảnh hưởng là “không nhất quán với Filebeat; vượt quyền cần thiết”. Cách sửa theo báo cáo: mount root CA vào container, bật verify, và tạo vai trò đặc quyền tối thiểu (kiến nghị 3).

- [ ] Người vận hành đăng nhập dashboard bằng tài khoản nội bộ của OpenSearch Security qua HTTPS; trên VPS cổng 443 chỉ bind 127.0.0.1 nên phải qua SSH tunnel, thêm một lớp xác thực SSH.

  **Giải thích:**
  > Người vận hành mở dashboard bằng trình duyệt qua HTTPS và đăng nhập bằng tài khoản nội bộ của OpenSearch Security. OpenSearch Security là plugin quản lý người dùng và quyền của Indexer. “Nội bộ” nghĩa là người dùng khai báo ngay trong `internal_users.yml`, không lấy từ LDAP hay Active Directory. Runbook bước F1 ghi đăng nhập bằng `admin`.
  >
  > Trên VPS, `docker-compose.vps.yml` bind cổng 443 của dashboard vào `127.0.0.1`, nên từ Internet không mở được. Muốn xem dashboard, bạn mở SSH tunnel từ laptop:
  >
  > `ssh -N -L 8443:127.0.0.1:443 -L 9200:127.0.0.1:9200 user@<IP-VPS>`
  >
  > rồi vào `https://localhost:8443`. SSH tunnel là đường hầm mã hoá: cổng 8443 trên laptop được chuyển qua kết nối SSH tới cổng 443 trên chính VPS. `-N` nghĩa là chỉ mở tunnel, không mở shell.
  >
  > Như vậy người vận hành qua hai lớp xác thực: đăng nhập SSH vào VPS, rồi đăng nhập dashboard. Mục 2.9 giải thích vì sao không dùng UFW để chặn: Docker publish cổng bằng chain iptables riêng đi trước UFW, nên `ufw deny` không chặn được cổng Docker.

- [ ] `securityadmin.sh` xác thực bằng chứng chỉ admin (`admin.pem`, khớp `authcz.admin_dn`), không dùng mật khẩu.

  **Giải thích:**
  > `securityadmin.sh` là công cụ nạp cấu hình bảo mật (người dùng, vai trò, ánh xạ) từ các tệp YAML vào chỉ mục bảo mật của Indexer. Indexer đọc người dùng và quyền từ chỉ mục này, nên sửa `internal_users.yml` chỉ có hiệu lực sau khi nạp.
  >
  > Công cụ này không dùng mật khẩu. Nó xác thực bằng chứng chỉ client: lệnh ở mục 3.3 truyền `-cert admin.pem -key admin-key.pem -cacert root-ca.pem`. Indexer so tên chủ thể (DN, Distinguished Name) của chứng chỉ với danh sách `plugins.security.authcz.admin_dn` trong `wazuh.indexer.yml`, ở đây là `CN=admin,OU=Wazuh,O=Wazuh,L=California,C=US`. Khớp thì được quyền quản trị bảo mật.
  >
  > Các cờ khác: `-cd` chỉ thư mục chứa YAML; `-t internalusers` chỉ nạp riêng người dùng (dùng ở bước D5); `-nhnv` bỏ kiểm tên máy; `-icl` bỏ kiểm tên cụm.
  >
  > Hai điều cần nhớ:
  > - Chưa chạy `securityadmin.sh` thì mọi yêu cầu trả `OpenSearch Security not initialized` (HTTP 503) và không đăng nhập được dashboard (mục 3.3). `scripts/deploy.sh` tự chạy bước này.
  > - Ai giữ `admin-key.pem` thì đổi được mọi người dùng và quyền mà không cần mật khẩu. Vì vậy `config/certs/` bị loại khỏi git, và trên máy chỉ chủ sở hữu đọc được thư mục này.

- [ ] TLS: chứng chỉ sinh bằng `generate-certs.yml` cho 3 node, chung một `root-ca`; `config/certs/` bị loại khỏi git; transport của Indexer tắt kiểm tên máy (`enforce_hostname_verification: false`).

  **Giải thích:**
  > TLS (Transport Layer Security) là lớp mã hoá đứng sau HTTPS. Nó làm hai việc: mã hoá dữ liệu trên đường truyền, và cho bên gọi kiểm danh tính bên nhận qua chứng chỉ. Chứng chỉ là tệp chứa tên máy và khoá công khai, được một CA (Certificate Authority, đơn vị cấp chứng chỉ) ký. Bên nào tin CA thì tin chứng chỉ do CA đó ký.
  >
  > Trong dự án, `generate-certs.yml` chạy image `wazuh/wazuh-certs-generator:0.0.2` theo `config/certs.yml`, gồm ba node `wazuh.indexer`, `wazuh.manager`, `wazuh.dashboard`. Công cụ tạo một `root-ca` tự ký (self-signed), rồi ký chứng chỉ cho từng node và chứng chỉ `admin`. Tệp `root-ca-manager.pem` có nội dung giống hệt `root-ca.pem`. Các chứng chỉ hiện có hạn tới tháng 10/2036.
  >
  > Khoá riêng (`*-key.pem`, `root-ca.key`) nằm trong `config/certs/`. Thư mục này có trong `.gitignore` nên không lên git.
  >
  > Giữa các node Indexer (kênh transport), `wazuh.indexer.yml` đặt `enforce_hostname_verification: false`, tức không kiểm tên máy. Với một node duy nhất, ảnh hưởng nhỏ. Khi mở rộng thành cụm, nên bật lại.
  >
  > Kiến nghị 1 của báo cáo yêu cầu sinh lại chứng chỉ khi áp dụng cho doanh nghiệp thật.


### Phân quyền

- [ ] Indexer (OpenSearch Security): người dùng khai báo trong `internal_users.yml`; `admin` và `kibanaserver` là tài khoản mẫu. `admin` mang vai trò `all_access` (toàn quyền); correlator và Filebeat đều dùng `admin`.

  **Giải thích:**
  > Indexer dùng plugin OpenSearch Security để quản lý người dùng và quyền. Người dùng nội bộ khai báo trong `internal_users.yml`. Mỗi người có một dòng `hash`, là mật khẩu đã băm bằng bcrypt. Băm là biến mật khẩu thành chuỗi không đảo ngược được, nên tệp không chứa mật khẩu gốc. Vai trò (role) là một gói quyền, ví dụ được đọc index nào, được ghi index nào. Người dùng nhận quyền qua vai trò được gắn.
  >
  > Trong dự án, `admin` và `kibanaserver` là tài khoản mẫu đi kèm image. `admin` mang vai trò `all_access`, tức toàn quyền: đọc, ghi, xoá mọi index và sửa cả cấu hình bảo mật. `wazuh.indexer.yml` còn cho `all_access` gọi REST API bảo mật (`restapi.roles_enabled`). `kibanaserver` là tài khoản dịch vụ của dashboard.
  >
  > Điểm cần tự nói ra: Filebeat, correlator và người vận hành đều dùng chung `admin`. Lộ mật khẩu ở bất kỳ chỗ nào thì kẻ tấn công có toàn quyền trên kho alert, kể cả xoá dấu vết. Dùng chung cũng khiến không phân biệt được hành động nào do thành phần nào hay người nào làm.

- [ ] Wazuh API (RBAC): `wazuh-wui` mang vai trò `administrator`: quản lý và xoá agent, sửa rule/decoder, khởi động lại manager, gửi lệnh active response, nạp sự kiện.

  **Giải thích:**
  > Wazuh API là cổng điều khiển manager bằng HTTP, cổng 55000 trong container, publish ra 55500 trên host. API có RBAC riêng. RBAC (Role-Based Access Control) là phân quyền theo vai trò: quyền gắn vào vai trò, người dùng nhận quyền qua vai trò được gán. Giống thẻ nhân viên: thẻ “kế toán” mở được phòng kế toán, thẻ “quản trị” mở mọi phòng.
  >
  > Tài khoản `wazuh-wui` mà dashboard dùng mang vai trò `administrator`. Vai trò này làm được hầu hết mọi việc trên manager:
  > - xem, quản lý và xoá agent;
  > - sửa rule và decoder;
  > - khởi động lại manager;
  > - gửi lệnh active response xuống agent, ví dụ chặn IP;
  > - nạp sự kiện vào manager.
  >
  > Vì vậy `wazuh-wui` là tài khoản nguy hiểm nhất nếu lộ. Với nó, kẻ tấn công có thể xoá agent, sửa luật cho hết bắt, hoặc khởi động lại manager liên tục. SIEM bị làm mù trong khi dashboard vẫn chạy bình thường. Ngày 01/12/2026, container attacker đã đăng nhập được API bằng mật khẩu mặc định của tài khoản này; mật khẩu đã được đổi cùng ngày (mục 2.9).

- [ ] Chưa tách tài khoản theo người hoặc vai trò, chưa có MFA. Đây là đánh đổi của thiết kế "một người vận hành", phải tự nói ra được.

  **Giải thích:**
  > MFA (Multi-Factor Authentication) là xác thực nhiều yếu tố: ngoài mật khẩu còn cần thêm mã OTP trên điện thoại hoặc khoá phần cứng. Tách tài khoản theo người nghĩa là mỗi người một tài khoản riêng. Tách theo vai trò nghĩa là người chỉ xem dashboard thì chỉ có quyền đọc.
  >
  > Hệ thống hiện chưa làm cả hai. Người vận hành đăng nhập dashboard bằng `admin`. Dashboard gọi API bằng `wazuh-wui` vai trò `administrator`, với `run_as: false`. Không có tài khoản chỉ đọc, không có MFA.
  >
  > Đây là đánh đổi của thiết kế “một người vận hành”: doanh nghiệp vừa và nhỏ thường chỉ có một người phụ trách CNTT kiêm nhiệm, và thêm tài khoản, vai trò làm tăng việc quản trị. Bù lại, trên VPS mọi cổng quản trị chỉ bind `127.0.0.1`, người vận hành phải qua SSH trước. Báo cáo hiện chưa ghi điểm này thành một dòng trong bảng hạn chế, nên bạn cần tự nói ra.
  >
  > Khi có nhiều người: tạo tài khoản riêng từng người trong OpenSearch Security; dùng vai trò chỉ đọc cho người xem (`opensearch_dashboards.yml` đã nhắc vai trò `kibana_read_only`); dùng RBAC của Wazuh API cho thao tác trên manager.

- [ ] Quyền tối thiểu correlator thật sự cần: đọc `wazuh-alerts-*`, ghi và tạo `siem-correlated-*`, cộng quyền tạo index template `siem-correlated` lúc khởi động (hoặc tạo sẵn template từ trước). Báo cáo đã nêu điểm này trong hạn chế và kiến nghị.

  **Giải thích:**
  > Nguyên tắc đặc quyền tối thiểu (least privilege): mỗi tài khoản chỉ có đúng quyền nó cần cho việc của nó. Giống nhân viên giao hàng chỉ cần chìa khoá cổng, không cần chìa két sắt.
  >
  > Đọc `indexer.py` thấy correlator chỉ gửi ba loại yêu cầu tới Indexer:
  > - `POST /wazuh-alerts-*/_search`: đọc alert;
  > - `PUT /siem-correlated-*/_doc/<id>`: ghi alert tương quan, index được tạo khi ghi lần đầu;
  > - `PUT /_index_template/siem-correlated`: tạo index template lúc khởi động (`sinks.py`).
  >
  > Vậy vai trò tối thiểu gồm: quyền đọc trên `wazuh-alerts-*`; quyền ghi và tạo index trên `siem-correlated-*`; thêm quyền tạo index template ở mức cụm, hoặc tạo sẵn template một lần bằng tài khoản quản trị rồi bỏ quyền này. Hiện correlator dùng `admin` với `all_access`, thừa rất nhiều.
  >
  > Báo cáo nêu điểm này ở bảng hạn chế (“vượt quyền cần thiết”) và kiến nghị 3 (“tạo vai trò đặc quyền tối thiểu cho correlator”). Vai trò này chưa được tạo.


### Thực trạng kiểm tra và đã sửa ngày 01/12/2026

- [ ] Trước khi sửa, chỉ `admin` đã đổi mật khẩu (mật khẩu mặc định trả 401).

  **Giải thích:**
  > Ngày 01/12/2026, các tài khoản được thử bằng mật khẩu mặc định công khai của Wazuh. Phép thử chỉ đọc mã HTTP trả về, không in mật khẩu. HTTP 200 nghĩa là đăng nhập được. HTTP 401 (Unauthorized) nghĩa là bị từ chối vì sai thông tin xác thực.
  >
  > Trước khi sửa, chỉ `admin` trả 401. Lý do: giai đoạn D của runbook lúc đó chỉ bắt buộc đổi `admin`. Bước D2 thay dòng `hash` của `admin` trong `internal_users.yml`, D3 sửa `INDEXER_PASSWORD` trong `.env`, D4 chạy lại `deploy.sh`. Nhật ký triển khai ghi bước này lúc 16:20:35 ngày 18/10/2026, kết quả OK (Bảng 3.6).
  >
  > Bài học: một tài khoản đạt chưa có nghĩa hệ thống đã sạch mật khẩu mặc định. Stack này có ba tài khoản cần đổi: `admin`, `kibanaserver` và `wazuh-wui`. Phép kiểm tra đúng là thử từng tài khoản và mong đợi 401 ở cả ba.

- [ ] `kibanaserver` và `wazuh-wui` từng dùng mật khẩu mặc định (200). **Đã đổi ngày 01/12**: `wazuh-wui` đổi qua API rồi cập nhật `.env`, `wazuh.yml` của dashboard, tạo lại manager và dashboard; `kibanaserver` đổi hash trong `internal_users.yml`, nạp bằng `securityadmin.sh -t internalusers`. Nay cả ba tài khoản từ chối mật khẩu mặc định (401). Báo cáo mục 2.9 đã ghi lại.

  **Giải thích:**
  > Kiểm tra ngày 01/12/2026 cho thấy `kibanaserver` và `wazuh-wui` vẫn nhận mật khẩu mặc định (HTTP 200). Cùng ngày, cả hai được đổi. Hai tài khoản thuộc hai hệ thống khác nhau nên cách đổi khác nhau.
  >
  > `wazuh-wui` thuộc Wazuh API (runbook bước D6):
  > - lấy JWT bằng mật khẩu cũ, rồi gọi `PUT /security/users/<id>` với mật khẩu mới;
  > - sửa `API_PASSWORD` trong `.env` và dòng `password:` trong `wazuh.yml` của dashboard;
  > - tạo lại container manager và dashboard bằng `docker compose up -d --force-recreate wazuh.manager wazuh.dashboard`.
  >
  > `kibanaserver` thuộc Indexer (runbook bước D5):
  > - sinh hash mới bằng `hash.sh`, thay dòng `hash:` của `kibanaserver` trong `internal_users.yml`;
  > - sửa `DASHBOARD_PASSWORD` trong `.env` để dashboard dùng mật khẩu mới;
  > - nạp riêng người dùng bằng `securityadmin.sh -t internalusers`.
  >
  > Kiểm tra lại: `admin`, `kibanaserver`, `wazuh-wui` đều trả 401 với mật khẩu mặc định. Mục 2.9 của báo cáo đã ghi lại phát hiện và việc sửa.
  >
  > Lưu ý khi chọn mật khẩu: API đòi chữ hoa, chữ thường, số và một ký tự đặc biệt. Runbook dùng dấu `.` vì các ký tự như `$` hay dấu nháy dễ vỡ khi đọc qua `.env` và shell.

- [ ] **Container attacker gọi thẳng được tài khoản quản trị** qua mạng Docker `siem-raw_default`: `wazuh.manager:55000` bằng `wazuh-wui` mặc định (200), `wazuh.indexer:9200` bằng `kibanaserver` mặc định (200, đọc được `wazuh-alerts-*`). Bind 127.0.0.1 chỉ chặn từ Internet. Kẻ chiếm được một máy trong lab có thể xoá agent, sửa luật, khởi động lại manager, tức tắt được chính SIEM. Sau khi đổi mật khẩu, attacker nhận 401 ở cả hai đường.

  **Giải thích:**
  > Container `attacker` là máy tấn công giả lập trong lab. Theo `docker/attacker/docker-compose.yml`, nó gắn vào mạng `siem-raw_default`, là mạng Docker do stack chính tạo ra. Mạng Docker giống một mạng LAN ảo: container trong đó gọi nhau trực tiếp bằng tên, như `wazuh.manager` hay `wazuh.indexer`.
  >
  > Bind `127.0.0.1` chỉ quyết định cổng được publish ra **host** ở địa chỉ nào. `127.0.0.1:9200:9200` nghĩa là chỉ tiến trình trên chính VPS gọi được `127.0.0.1:9200`, còn từ Internet thì không. Cấu hình này không chạm tới mạng Docker bên trong. Container cùng mạng gọi thẳng `wazuh.indexer:9200` hay `wazuh.manager:55000`, tới thẳng cổng của container, không đi qua cổng publish. Giống khoá cửa chính toà nhà nhưng các phòng bên trong vẫn thông nhau.
  >
  > Ngày 01/12/2026, từ container attacker:
  > - `wazuh.manager:55000` với `wazuh-wui` và mật khẩu mặc định: 200;
  > - `wazuh.indexer:9200` với `kibanaserver` và mật khẩu mặc định: 200, đọc được `wazuh-alerts-*`.
  >
  > Với `wazuh-wui` (vai trò `administrator`), kẻ chiếm được một máy trong lab có thể xoá agent, sửa luật, khởi động lại manager, tức tắt được chính SIEM. Đọc được alert còn cho kẻ tấn công biết mình đã bị phát hiện hay chưa.
  >
  > Sau khi đổi mật khẩu, attacker nhận 401 ở cả hai đường. Đường mạng thì vẫn còn, nên mật khẩu mạnh là lớp chặn chính ở đây.

- [ ] Vì sao phải tạo lại manager khi đổi mật khẩu API: mỗi lần khởi động, manager chạy `create_user.py` đặt mật khẩu `wazuh-wui` theo `API_PASSWORD` trong biến môi trường; dashboard thì đọc mật khẩu API từ `wazuh.yml`, không từ `.env`.

  **Giải thích:**
  > Đổi mật khẩu `wazuh-wui` qua API thôi chưa đủ, phải tạo lại container manager. Lý do nằm ở cách image Wazuh khởi động.
  >
  > Mỗi lần container manager khởi động, nó chạy script `create_user.py`. Script này đặt mật khẩu của `wazuh-wui` theo biến môi trường `API_PASSWORD`, lấy từ `.env` qua `docker-compose.yml`. Nếu chỉ đổi qua API mà `.env` còn mật khẩu cũ, lần khởi động sau manager sẽ trả mật khẩu về giá trị cũ, kể cả mật khẩu mặc định.
  >
  > Biến môi trường của container được chốt lúc tạo container. Vì vậy `docker compose restart` không nhận giá trị mới trong `.env`. Phải tạo lại bằng `docker compose up -d --force-recreate`.
  >
  > Dashboard thì khác: nó đọc mật khẩu API từ tệp `wazuh.yml` (mount vào `/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml`), không đọc `API_PASSWORD` trong `.env`. Quên sửa `wazuh.yml` thì dashboard không gọi được API.
  >
  > Vậy ba nơi phải khớp nhau:
  > - mật khẩu lưu trong API;
  > - `API_PASSWORD` trong `.env`, cho manager;
  > - `password` trong `wazuh.yml`, cho dashboard.

- [ ] Bí mật trong git: `.env`, `internal_users.yml` và nay cả `wazuh.yml` được đánh dấu `skip-worktree` (bước B2 của `vps-deploy.sh`), nên thay đổi trên máy không bị `git add` đưa vào commit; trong git chỉ có giá trị mặc định. `.env`, `wazuh.yml`, `authd.pass` đã đặt quyền 600.

  **Giải thích:**
  > Git là công cụ quản lý phiên bản mã nguồn. Bình thường, khi bạn sửa một tệp git đang theo dõi, `git status` báo thay đổi và `git add` đưa nó vào commit. Cờ `skip-worktree`, đặt bằng `git update-index --skip-worktree <tệp>`, bảo git coi như tệp trên máy không đổi. Git bỏ qua thay đổi cục bộ, nên `git add -A` không đưa mật khẩu thật vào commit. Trong repo chỉ còn bản có giá trị mặc định.
  >
  > Bước B2 của `vps-deploy.sh` và runbook đánh dấu ba tệp: `docker/single-node/.env`, `config/wazuh_indexer/internal_users.yml` và `config/wazuh_dashboard/wazuh.yml`. Lệnh `git ls-files -v` hiện chữ `S` ở đầu dòng của cả ba tệp.
  >
  > Quyền tệp: `.env`, `wazuh.yml` và `authd.pass` đã `chmod 600`, tức chỉ chủ sở hữu đọc và ghi được (bước D7). `authd.pass`, `ossec.vps.conf` và khoá trong `config/certs/` không được git theo dõi vì nằm trong `.gitignore`.
  >
  > Điểm dễ nhầm:
  > - `skip-worktree` chỉ có hiệu lực trên máy đã đặt cờ. Clone mới thì phải đặt lại.
  > - Muốn cập nhật bản trong git thì phải gỡ cờ trước bằng `--no-skip-worktree`, như mục rollback của runbook ghi.
  > - Các bản sao lưu `*.bak-*` do bước D tạo ra không được git theo dõi và cũng không nằm trong `.gitignore`. Cờ `skip-worktree` không bảo vệ chúng, nên `git add -A` vẫn đưa được chúng vào commit.

- [ ] Quy trình đã cập nhật: runbook giai đoạn D có D5 (`kibanaserver`), D6 (`wazuh-wui`) bắt buộc và D7 (`chmod 600`); `vps-deploy.sh` giai đoạn D kiểm tra cả ba tài khoản từ chối mật khẩu mặc định. Còn lại chưa làm: correlator và Filebeat vẫn dùng `admin`, correlator tắt kiểm chứng chỉ, chưa tách tài khoản theo người, chưa có MFA.

  **Giải thích:**
  > Sau ngày 01/12/2026, quy trình triển khai được bổ sung để lần dựng lại sau không lặp lỗi.
  >
  > Trong `docs/runbook-deploy.md`, giai đoạn D có thêm:
  > - D5 (bắt buộc): đổi `kibanaserver` cùng `DASHBOARD_PASSWORD`;
  > - D6 (bắt buộc): đổi `wazuh-wui` qua API, sửa `.env` và `wazuh.yml`, tạo lại manager và dashboard, kiểm tra cả từ host lẫn từ container trong mạng `siem-raw_default`;
  > - D7: `chmod 600` cho `.env`, `wazuh.yml`, `authd.pass`.
  >
  > Trong `vps-deploy.sh`, phần kiểm tra của giai đoạn D có ba dòng: `admin`, `kibanaserver`, `wazuh-wui` đều phải trả 401 với mật khẩu mặc định. Script chỉ tự đổi được `admin` và `kibanaserver` (`bash vps-deploy.sh D admin`, `bash vps-deploy.sh D kibanaserver`). `wazuh-wui` vẫn đổi tay theo D6.
  >
  > Những việc chưa làm, nên nói thẳng khi bị hỏi:
  > - correlator và Filebeat vẫn dùng `admin`;
  > - correlator vẫn tắt kiểm chứng chỉ (`INDEXER_VERIFY_CERTS=false`);
  > - chưa tách tài khoản theo người, chưa có MFA.
  >
  > Chú thích đầu `vps-deploy.sh` vẫn ghi `D kibanaserver` là “tuỳ chọn”, chưa khớp với runbook ghi bắt buộc.


### Tự kiểm tra

- [ ] Một agent mới muốn gửi log vào manager phải qua những bước xác thực nào, trong lab và trên VPS? *(Gợi ý: Khối `<auth>` và `client.keys`.)*

  <details><summary>Trả lời mẫu</summary>

  > Agent qua hai bước xác thực: đăng ký ở cổng 1515, rồi gửi log có mã hoá ở cổng 1514.
  >
  > Bước một là đăng ký với dịch vụ `authd`, cấu hình trong khối `<auth>`. Trong lab, `use_password=no`, nên agent nào tới được cổng 1515 cũng được cấp khoá. Trên VPS, `ossec.vps.conf` đặt `use_password=yes`; agent phải gửi đúng mật khẩu trong `authd.pass`, runbook bước E2 truyền qua biến `WAZUH_REGISTRATION_PASSWORD`. Manager không kiểm chứng chỉ của agent (`ssl_verify_host=no`) và không gắn khoá với IP (`use_source_ip=no`).
  >
  > Bước hai là gửi log. Đăng ký xong, manager và agent cùng giữ một khoá riêng trong `client.keys`. Agent mã hoá sự kiện bằng khoá đó; manager giải mã được thì biết đúng là agent ấy. Lộ khoá thì giả được agent đó.
  >
  > (mục 2.3.1, 3.9.1)

  </details>

- [ ] Correlator đang dùng tài khoản có quyền gì? Nó cần tối thiểu quyền gì? *(Gợi ý: Vai trò `all_access` so với hai index nó thật sự dùng.)*

  <details><summary>Trả lời mẫu</summary>

  > Correlator đang dùng tài khoản `admin` của Indexer, vai trò `all_access`, tức toàn quyền: đọc, ghi, xoá mọi index và sửa cả cấu hình bảo mật.
  >
  > Việc thật của nó hẹp hơn nhiều. Mã trong `indexer.py` chỉ gửi ba loại yêu cầu: tìm kiếm trên `wazuh-alerts-*`, ghi tài liệu vào `siem-correlated-*`, và tạo index template `siem-correlated` khi khởi động. Vậy vai trò tối thiểu gồm quyền đọc `wazuh-alerts-*`, quyền ghi và tạo index `siem-correlated-*`, cộng quyền tạo template, hoặc tạo sẵn template bằng tài khoản quản trị.
  >
  > Thêm nữa, correlator tắt kiểm chứng chỉ (`INDEXER_VERIFY_CERTS=false`), nên mật khẩu `admin` có thể lộ cho kẻ giả làm Indexer. Hai điểm này nằm trong bảng hạn chế và kiến nghị 3: tạo vai trò đặc quyền tối thiểu, mount root CA và bật verify.
  >
  > (mục 2.9, Kết luận)

  </details>

- [ ] Một máy trong mạng bị chiếm thì kẻ tấn công dùng gì để làm mù SIEM, và sửa gì để chặn? *(Gợi ý: Mục ta-19: mật khẩu mặc định và mạng Docker chung.)*

  <details><summary>Trả lời mẫu</summary>

  > Kẻ tấn công dùng tài khoản dịch vụ còn giữ mật khẩu mặc định và gọi thẳng qua mạng Docker chung. Ngày 01/12/2026, từ container attacker trong mạng `siem-raw_default`, `wazuh-wui` vào được `wazuh.manager:55000`, `kibanaserver` vào được `wazuh.indexer:9200`.
  >
  > `wazuh-wui` có vai trò `administrator` của Wazuh API, đủ để xoá agent, sửa luật, khởi động lại manager. Như vậy là làm mù được SIEM. Bind `127.0.0.1` không chặn được đường này, vì nó chỉ giới hạn cổng publish ra host, còn container cùng mạng Docker gọi thẳng nhau.
  >
  > Đã sửa cùng ngày: đổi mật khẩu cả hai tài khoản, nay attacker nhận 401. Runbook thêm D5, D6 bắt buộc, và `vps-deploy.sh` kiểm cả ba tài khoản từ chối mật khẩu mặc định. Một biện pháp bổ sung mà báo cáo chưa nêu là tách máy lab khỏi mạng Docker của SIEM và giảm quyền các tài khoản dịch vụ.
  >
  > (mục 2.9)

  </details>

- [ ] Syslog không có xác thực, vì sao vẫn dùng, giảm rủi ro bằng cách nào? *(Gợi ý: Mục 2.3.2.)*

  <details><summary>Trả lời mẫu</summary>

  > Vẫn dùng syslog vì nhiều thiết bị như router, switch, firewall, NAS không cài được agent và chỉ biết gửi syslog. Bỏ syslog thì mất log của các thiết bị này.
  >
  > Syslog qua UDP không có xác thực. Manager chỉ lọc theo `<allowed-ips>`, mà IP nguồn của gói UDP giả mạo được. Đây là giới hạn của giao thức.
  >
  > Đồ án giảm rủi ro bằng ba cách:
  > - chỉ cho phép dải mạng riêng, và khi triển khai thật thì thu hẹp đúng dải LAN của doanh nghiệp;
  > - đặt máy chủ SIEM trong vùng mạng quản trị;
  > - trên VPS, cổng 514/udp chỉ bind `127.0.0.1`, nên từ Internet không gửi vào được.
  >
  > Ngoài ra, gói UDP bị mất thì không khôi phục được; báo cáo ghi điều này ở hạn chế “một node, không HA”.
  >
  > (mục 2.3.2, 2.9, 3.9.1)

  </details>

- [ ] "Nhiều người vận hành thì phân quyền thế nào?" *(Gợi ý: Tách tài khoản theo người, vai trò chỉ đọc cho người xem dashboard, RBAC của Wazuh API.)*

  <details><summary>Trả lời mẫu</summary>

  > Nhiều người vận hành thì phải tách tài khoản theo người và phân quyền theo vai trò. Hệ thống hiện chưa làm vì được thiết kế cho một người vận hành.
  >
  > Ở Indexer, tạo tài khoản riêng cho từng người trong OpenSearch Security thay vì dùng chung `admin`. Người chỉ xem dashboard nhận vai trò chỉ đọc. Người phân tích được đọc `wazuh-alerts-*` và `siem-correlated-*`. Chỉ quản trị viên giữ `all_access`.
  >
  > Ở Wazuh API, dùng RBAC: tạo vai trò hẹp cho người chỉ cần xem agent, giữ `administrator` cho người quản trị. Có thể bật `run_as` để quyền API đi theo người đăng nhập dashboard thay vì luôn là `wazuh-wui` (chưa kiểm chứng trong dự án).
  >
  > Thêm MFA cho đăng nhập, và cho các tài khoản dịch vụ như correlator dùng vai trò đặc quyền tối thiểu.
  >
  > (mục 2.9, Kết luận, kiến nghị 3)

  </details>


---

## Tầng 8. Kiểm thử và đánh giá

*Chương 4. Phần hội đồng hỏi nhiều nhất.*

Tầng này đi qua Chương 4 của báo cáo: hệ thống được kiểm thử bằng cách nào và các con số đo được nói lên điều gì. Đây là phần hội đồng hỏi nhiều nhất. Con số nào cũng có thể bị hỏi lại: đo bằng công cụ gì, trong điều kiện nào, và điều kiện đó làm nó kém tin cậy ở đâu.

Tầng chia bốn nhóm: phương pháp đo; năm lần đo Recall; bốn lần đo FP cùng tài nguyên; so sánh hai lớp và các tình huống phản biện.

Đọc xong, bạn phải tự giải thích được từng con số, nói được vì sao nó ra như vậy, và tự nêu giới hạn của nó trước khi hội đồng hỏi.

**Đọc gì:**

- Báo cáo Chương 4
- `scripts/eval_detection.py`, `scripts/simulate_attack.py`, `scripts/replay_fp.py`
- Các tệp trong `data/results/` (xem nguồn ở tầng 10)
- `docs/giao-trinh-hieu-he-thong.md`, Chương 4

### Phương pháp

- [ ] TP / FN / FP / TN trong ngữ cảnh SIEM. Không dùng accuracy vì mỗi dòng log lành tính là một TN, nên accuracy luôn gần 100%.

  **Giải thích:**
  > **Ma trận nhầm lẫn** (confusion matrix) là bảng bốn ô dùng để chấm một hệ thống phát hiện. Mỗi ô trả lời hai câu: có tấn công thật hay không, và hệ thống có báo hay không.
  >
  > - **TP** (true positive, dương tính thật): có tấn công và alert kỳ vọng xuất hiện. Ví dụ: chạy kịch bản `exfil` và correlator sinh `mass_data_export_by_user [nvhung]`.
  > - **FN** (false negative, âm tính giả): có tấn công nhưng alert kỳ vọng không xuất hiện. Ví dụ: lần đo 18/10, kịch bản `full` chạy nhưng `brute_force_then_success` không kích hoạt.
  > - **FP** (false positive, dương tính giả): không có tấn công nhưng hệ thống vẫn báo. Trong đồ án, mọi alert tương quan rơi vào cửa sổ chỉ có log nền đều tính là FP.
  > - **TN** (true negative, âm tính thật): không có tấn công và hệ thống im lặng.
  >
  > Đồ án không dùng **accuracy** (độ chính xác tổng: số lần đúng chia tổng số lần). Lý do là TN không đếm được một cách có nghĩa. Mỗi dòng log lành tính đều có thể coi là một TN. Trong 30,6 ngày log nền, lớp 1–2 sinh trung bình 147 alert/ngày, tức khoảng 4.500 alert lành tính. Giả sử hệ thống bỏ sót cả 6 tấn công kỳ vọng, accuracy vẫn khoảng 99,9% (tính tay để minh hoạ). Con số đẹp nhưng không nói gì về khả năng bắt tấn công.
  >
  > Khi hội đồng hỏi TN bằng bao nhiêu, bạn trả lời: đồ án không đếm TN vì không có đơn vị đếm tự nhiên, nên dùng Recall, Precision và FP/ngày thay cho accuracy (mục 4.1).

- [ ] Recall = TP/(TP+FN); Precision = TP/(TP+FP); F1; FP/ngày là chỉ số quan trọng nhất với SMB; MTTD tính từ sự kiện cuối tới dòng log "N finding" của correlator.

  **Giải thích:**
  > Đây là các công thức chấm điểm. Mỗi chỉ số trả lời một câu hỏi khác nhau.
  >
  > - **Recall** (độ phủ) = TP/(TP+FN): trong số tấn công đã xảy ra, hệ thống bắt được bao nhiêu phần. Lần đo 18/10 có TP = 3, FN = 3, nên Recall = 3/6 = 50%.
  > - **Precision** (độ chuẩn) = TP/(TP+FP): trong số alert hệ thống sinh ra, bao nhiêu phần là đúng. Với TP = 6, FP = 0, Precision = 100% (`data/results/report-day20.txt`).
  > - **F1** là trung bình điều hoà của hai chỉ số trên: F1 = 2·P·R/(P+R). F1 chỉ cao khi cả hai cùng cao. Lần 18/11 ra F1 = 100%.
  > - **FP/ngày** = số alert tương quan trong cửa sổ log nền chia số ngày của cửa sổ. Đây là chỉ số quan trọng nhất với SMB (doanh nghiệp vừa và nhỏ), vì mỗi FP tốn thời gian của một người IT kiêm nhiệm. Đồ án đo được 0 alert trong 30,6 ngày, tức 0,0.
  > - **MTTD** (mean time to detect, độ trễ phát hiện) tính từ lúc gửi sự kiện cuối của kịch bản tới lúc correlator ghi dòng log `Rule '…': N finding`.
  >
  > Hai chỗ dễ bị hỏi. Thứ nhất, TP lấy từ các lần chạy kịch bản, còn FP lấy từ cửa sổ log nền riêng, nên Precision ở đây ghép hai phép đo khác nhau. Thứ hai, MTTD không đo bằng `@timestamp` của alert tương quan. Correlator ghi đè finding cũ mỗi vòng quét, nên trường này trôi theo giờ quét (mục 2.6.5).
  >
  > Công cụ tính là `scripts/eval_detection.py` với ba chế độ `--fp-window`, `--recall`, `--report` (mục 4.1).

- [ ] Tám kịch bản đơn (Bảng 4.1) và alert kỳ vọng của từng kịch bản. Chế độ `all` thực ra ghép 5 kịch bản (scan-then-login, full, spray, impossible-travel, insider; 71 sự kiện), ba kịch bản còn lại nằm sẵn bên trong; `priv-config` không có trong `all`. `--delay` phải ≤ 1 giây.

  **Giải thích:**
  > `scripts/simulate_attack.py` là công cụ tạo tấn công giả. Nó sinh dòng log giống log ERP và log firewall thật, gửi vào manager, rồi in ra danh sách alert bạn nên chờ.
  >
  > Bảng 4.1 có tám kịch bản:
  > - `bruteforce`: 8 lần sai mật khẩu một tài khoản; kỳ vọng 100111, 100120.
  > - `spray`: một IP thử 10 tài khoản khác nhau; kỳ vọng 100111, 100121.
  > - `exfil`: 6 lần xuất dữ liệu lớn; kỳ vọng 100130, 100131, `mass_data_export_by_user`.
  > - `portscan`: 20 lần bị firewall chặn; kỳ vọng 100200, 100220.
  > - `scan-then-login`: quét cổng rồi dò mật khẩu; kỳ vọng 100220, `scan_then_login_attempt`.
  > - `impossible-travel`: một tài khoản đăng nhập thành công từ 4 IP; kỳ vọng 100110, `impossible_travel`.
  > - `insider`: nhân viên đăng nhập hợp lệ, xuất dữ liệu, sửa giá; kỳ vọng 100131, 100150, `mass_data_export_by_user`.
  > - `full`: dò mật khẩu, vào được, tự cấp quyền admin, xuất dữ liệu, sửa giá; kỳ vọng 100120, 100141, 100131, 100150, `brute_force_then_success`, `account_takeover_to_exfil`.
  >
  > Chế độ `all` có 71 sự kiện. Trong mã, nó chạy nối tiếp `scan-then-login` (27), `full` (17), `spray` (10), `impossible-travel` (8), `insider` (9). Ba kịch bản `bruteforce`, `exfil`, `portscan` đã nằm sẵn bên trong các kịch bản này. Từ 22/11 có thêm `priv-config`, chỉ chạy được với `--via-agent`.
  >
  > Tham số `--delay` là số giây nghỉ giữa hai sự kiện. Nó phải ≤ 1 giây vì luật tần suất của Wazuh có cửa sổ cố định, ví dụ quét cổng cần 15 lần trong 60 giây. Nghỉ lâu quá thì sự kiện tràn khỏi cửa sổ và luật không kích hoạt.

- [ ] Recall tính trên 5 kịch bản có luật tương quan kỳ vọng (exfil, full, impossible-travel, insider, scan-then-login), thêm `priv-config` từ lần 4.

  **Giải thích:**
  > Recall của đồ án đo **lớp 3**, tức engine tương quan. Vì vậy nó chỉ tính các kịch bản có luật tương quan kỳ vọng. Có 5 kịch bản như vậy: `exfil`, `full`, `impossible-travel`, `insider`, `scan-then-login`. Ba kịch bản `bruteforce`, `spray`, `portscan` chỉ sinh alert Wazuh đơn lẻ nên không tính.
  >
  > Mẫu số là 6 vì `full` kỳ vọng hai luật: `brute_force_then_success [203.0.113.77]` và `account_takeover_to_exfil [nvhung]`. Từ lần 4 (22/11), khi chạy với `--via-agent erp01`, có thêm `priv-config` kỳ vọng `privilege_then_config_change [erp01]`, nên mẫu số thành 7.
  >
  > Cách đo: `eval_detection.py --recall` chạy từng kịch bản, chờ 75 giây (chu kỳ quét 60 giây cộng 15 giây dự phòng), rồi tìm trong index `siem-correlated-*` đúng cặp (tên luật, đối tượng). Script so cả đối tượng, không chỉ tên luật. Lý do: correlator quét lại cả cửa sổ mỗi chu kỳ, nên finding của kịch bản trước vẫn hiện lại khi kịch bản sau chạy. Ví dụ `mass_data_export_by_user [nvhung]` của `exfil` vẫn xuất hiện trong lúc chạy `insider`.
  >
  > Trong tệp kết quả, những dòng `[?]` chính là các finding còn sót đó. Chúng không được tính là TP, cũng không tính là FP. Nếu hội đồng chỉ vào các dòng `[?]`, bạn giải thích đúng như vậy.

- [ ] Hai cách đưa sự kiện vào: syslog thẳng vào manager (alert mang agent `wazuh.manager`); `--via-agent erp01` ghi vào `app.log` của erp01, giống log thật (có từ 22/11).

  **Giải thích:**
  > Có hai đường đưa sự kiện giả lập vào hệ thống.
  >
  > Đường thứ nhất là **syslog thẳng vào manager**. Syslog là giao thức gửi log qua mạng; ở đây dùng UDP cổng 514. `simulate_attack.py` đóng khung dòng log theo chuẩn syslog rồi gửi tới manager. Mọi alert sinh ra từ đường này mang agent `wazuh.manager`. Cách này nhanh và đơn giản. Nhược điểm là mọi kịch bản dồn về một agent, nên các luật ghép theo `agent.name` bị lệch. Xem hai mục về `noisy_agent_high_severity` và `privilege_then_config_change`.
  >
  > Đường thứ hai là **`--via-agent erp01`**, có từ 22/11/2026. Script dùng `docker exec` ghi dòng log vào `/var/log/erpapp/app.log` trong container erp01. Agent trên erp01 đọc tệp này như đọc log của app-logger, nên alert mang agent `erp01` giống log nghiệp vụ thật. Riêng sự kiện firewall vẫn đi syslog, vì firewall thật cũng đẩy syslog về manager. Chế độ này còn chạy được lệnh thật trên máy (sudo, sửa tệp cấu hình), nhờ vậy mới có kịch bản `priv-config`.
  >
  > Khi hội đồng hỏi log giả có giống log thật không, bạn trả lời: đường thứ hai giống hơn vì log đi qua agent, decoder và luật như log thật. Nội dung dòng log thì vẫn do đồ án tự viết (mục 4.2).

- [ ] Tấn công SSH thật từ attacker vào fs01 (`full-attack.sh`, `privesc.sh`): 135 alert lớp 1–2; lớp 3 có `brute_force_then_success [172.19.0.9]` và `privilege_then_config_change [fs01]`; lần đầu hỏng vì `known_hosts` còn khoá cũ.

  **Giải thích:**
  > Ngoài log giả lập, đồ án có chạy **tấn công SSH thật**. Container `attacker` trong mạng lab chạy `full-attack.sh` (do thám, dò mật khẩu, đăng nhập bằng tài khoản ketoan1), rồi `privesc.sh` (sudo lên root, sửa tệp cấu hình hệ thống). Cả hai nhằm vào fs01. Log ở đây do sshd, sudo và FIM trên fs01 sinh ra thật, đi qua agent fs01.
  >
  > Kết quả ngày 22/11/2026: lớp 1–2 sinh 135 alert từ luật có sẵn của Wazuh (5710, 5503, 5760, 5551, 5712, 5763, 40112, 5402/5403, 550, 554). Lớp 3 sinh `brute_force_then_success [172.19.0.9]`, trong đó 172.19.0.9 là IP của attacker, và `privilege_then_config_change [fs01]`. Buổi demo tự động 26/11 lặp lại đúng kết quả này.
  >
  > Lần chạy đầu ngày 22/11 hỏng ở bước đăng nhập. Tệp `known_hosts` là nơi máy SSH khách nhớ khoá của máy chủ đã gặp. fs01 được tạo lại nên khoá đổi, còn attacker vẫn giữ khoá cũ, nên đăng nhập thất bại. Xoá khoá cũ rồi chạy lại thì được (`data/results/attack-log.txt`). Sau khi đo, dấu vết tấn công trên fs01 đã được xoá.
  >
  > Lần chạy này không tính vào Recall. Giá trị của nó là cho thấy luật tương quan nhận được cả alert có sẵn của Wazuh (5710, 40112, 5402), không chỉ alert ERP tự viết. Lần chạy `full-attack.sh` ở bước G ngày 18/10 chỉ để kiểm tra đường đi của log, cũng không tính.


### Kết quả phát hiện

- [ ] Năm lần đo Recall: 18/10 (Chủ nhật) 3/6; 18/11 6/6; 20/11 ngoài giờ sau khi sửa 6/6; 22/11 Chủ nhật qua erp01 7/7; 26/11 demo tự động 7/7.

  **Giải thích:**
  > Recall được đo năm lần. Mỗi lần có tệp kết quả riêng trong `data/results/`:
  > - Lần 1: 16:32–16:37 Chủ nhật 18/10/2026, đạt **3/6** (`recall-day0.txt`).
  > - Lần 2 (bước K): 11:03–11:10 thứ Tư 18/11, đạt **6/6** (`recall-day20.txt`).
  > - Lần 3: 17:32–17:38 thứ Sáu 20/11, ngoài giờ, sau khi sửa bộ lọc đăng nhập, đạt **6/6** (`recall-ngoaigio-2026-11-20.txt`).
  > - Lần 4: 20:50–20:58 Chủ nhật 22/11, qua agent erp01, đạt **7/7** (`recall-via-agent-2026-11-22.txt`).
  > - Lần 5: 09:00–09:08 thứ Năm 26/11, cron chạy `scripts/demo_tan_cong.sh`, qua erp01, đạt **7/7** (`demo-2026-11-26.txt`).
  >
  > Mỗi lần có một vai trò riêng. Lần 1 lộ ra khoảng trống của bộ luật. Lần 2 là phép đo chính, chạy trong giờ hành chính. Lần 3 chứng minh bản sửa hoạt động ngoài giờ: trong lúc đo có 8 alert 100122 và không có alert 100110 nào. Lần 4 kiểm chứng trường hợp cuối tuần (7 alert 100123) và lần đầu đo `priv-config`. Lần 5 chạy tự động trong giờ hành chính, không có người can thiệp.
  >
  > Bảng 4.2 chỉ có bốn cột cho lần 1–4. Lần 5 được nêu trong văn bản mục 4.3. Mẹo nhớ: dãy 3 – 6 – 6 – 7 – 7.

- [ ] Lần 1 chỉ 3/6 vì chạy Chủ nhật: đăng nhập thành công mang 100123 trong khi 3 luật chỉ nhận 100110. Bộ luật không đổi giữa lần 1 và lần 2; chênh lệch là do thời điểm chạy.

  **Giải thích:**
  > Lần 1 chỉ đạt 3/6 vì chạy vào Chủ nhật. Ba FN là `brute_force_then_success`, `account_takeover_to_exfil` (kịch bản `full`) và `impossible_travel`.
  >
  > Cơ chế như sau. Trong Wazuh, khi luật con khớp thì alert mang ID luật con thay cho luật cha. Đăng nhập thành công bình thường là 100110 (level 3). Ngoài giờ ngày thường, luật con 100122 thay chỗ nó. Cuối tuần, luật con 100123 (level 6) thay chỗ nó. Lúc đó, ba luật tương quan trên chỉ nhận diện đăng nhập thành công bằng `rule.id` 100110. Chủ nhật thì không có alert 100110 nào, nên bước đăng nhập của chuỗi trống và luật không kích hoạt. Đồ án xác định nguyên nhân bằng cách tra alert lớp 1–2 trong Indexer: lần chạy này không có alert 100110 nào.
  >
  > Ba kịch bản còn lại vẫn đạt. `exfil` và `insider` không cần bước đăng nhập. `scan_then_login_attempt` nhận cả 100111 (đăng nhập thất bại) ở bước hai, nên vẫn ghép được.
  >
  > **Bộ luật không đổi giữa lần 1 và lần 2.** Lần 2 chạy thứ Tư trong giờ hành chính nên alert mang 100110 và cả ba luật kích hoạt. Vì vậy 3/6 lên 6/6 phản ánh thời điểm chạy, không phải hệ thống tốt lên sau 30 ngày.
  >
  > Ngày 20/11/2026, bộ lọc của bốn luật được thêm 100122 và 100123, kèm unit test `test_dang_nhap_thanh_cong_gom_ca_ngoai_gio`. Hội đồng có thể coi đây là điểm yếu. Bạn nên trình bày nó như một kết quả: quá trình đánh giá đã tìm ra một lỗi thật, xác định được nguyên nhân, sửa và đo lại (mục 4.3).

- [ ] `noisy_agent_high_severity` kích hoạt ngoài kỳ vọng do cách test: mọi sự kiện cùng một agent, cộng dồn 6 + 8 + 6 = 20 alert, đúng ngưỡng.

  **Giải thích:**
  > `noisy_agent_high_severity` là luật kiểu threshold (đếm ngưỡng): một máy sinh từ 20 alert mức ≥ 10 trong 15 phút thì báo, nhóm theo `agent.name`.
  >
  > Trong các lần đo Recall, luật này kích hoạt dù không kịch bản nào kỳ vọng nó. Nguyên nhân nằm ở cách test. `simulate_attack.py` gửi mọi sự kiện qua syslog, nên mọi alert cùng mang agent `wazuh.manager`. Các kịch bản chạy nối tiếp trong vài phút. Đếm alert mức ≥ 10: `exfil` có 6, `full` có 8 (100120, 100141 và 6 lần 100131), `insider` có 6. Cộng dồn 6 + 8 + 6 = 20, đúng ngưỡng, nên luật kích hoạt khi tới kịch bản `insider`.
  >
  > Ở lần 4 và lần 5, sự kiện ERP đi qua erp01 nên đối tượng của luật đổi thành `erp01`. Nguyên nhân vẫn là dồn nhiều kịch bản vào một máy trong 15 phút.
  >
  > Luật này không thuộc kịch bản nào nên không được tính vào TP hay FN. Nó cũng không tính là FP vì xảy ra trong lúc có tấn công. Luật làm đúng thiết kế của nó: một máy thật sự đang sinh nhiều alert mức cao. Trong 30 ngày log nền, luật này không kích hoạt lần nào. Khi hội đồng hỏi, bạn nói đây là hệ quả của cách test, còn luật vẫn chạy đúng (mục 4.3).

- [ ] `privilege_then_config_change` lần đầu kích hoạt ở lần 4. Trước đó sự kiện cấp quyền đi qua syslog (khác agent với sự kiện FIM) và erp01 chưa bật FIM realtime.

  **Giải thích:**
  > `privilege_then_config_change` là luật kiểu sequence (chuỗi có thứ tự). Trên **cùng một máy**, có sự kiện cấp quyền admin (100140, 100141, 5402, 5403, 60112) rồi trong 2 giờ có thay đổi tệp cấu hình do FIM phát hiện. FIM (File Integrity Monitoring) là chức năng của Wazuh theo dõi tệp bị sửa. Luật ghép hai bước theo `agent.name`.
  >
  > Luật này lần đầu kích hoạt ở lần đo 4 (22/11/2026), đối tượng `erp01`, mức high. Trước đó nó không thể kích hoạt vì hai lý do:
  > - Sự kiện cấp quyền đi qua syslog nên mang agent `wazuh.manager`. Sự kiện FIM thì mang agent của endpoint. Hai bước khác khoá ghép nên không nối được.
  > - FIM realtime (báo ngay khi tệp đổi) trên `/etc/erpapp` mới bật ở fs01, chưa bật ở erp01.
  >
  > Ngày 22/11, FIM realtime được bật cho erp01 và `vps-deploy.sh` được sửa theo. Chế độ `--via-agent erp01` cho kịch bản `priv-config` chạy thật trên erp01: ERP ghi sự kiện cấp quyền (100141), ketoan1 sudo lên root (5402), rồi `/etc/erpapp/config.conf` bị sửa (rule 550).
  >
  > Bài học: luật sequence chỉ đúng khi mọi bước có cùng khoá ghép. Luật viết đúng nhưng dữ liệu vào sai đường thì luật vẫn im lặng (mục 4.3).

- [ ] MTTD 52 – 54 giây, mới đo một lần nên chưa có phân bố.

  **Giải thích:**
  > MTTD (độ trễ phát hiện) là thời gian từ lúc tấn công xảy ra tới lúc hệ thống báo. Đồ án tính từ lúc gửi sự kiện cuối của kịch bản tới lúc correlator ghi dòng log finding.
  >
  > Phép đo làm **một lần** trên kịch bản `full` ngày 20/11/2026. 17 sự kiện được gửi từ 10:41:39 đến 10:41:43. Correlator ghi finding lúc 10:42:34,8 (`brute_force_then_success`), 10:42:35,0 (`account_takeover_to_exfil`) và 10:42:35,1 (`mass_data_export_by_user`). Báo cáo ghi độ trễ khoảng 52–54 giây sau sự kiện cuối.
  >
  > Con số này nằm trong một chu kỳ quét. Correlator không xử lý từng sự kiện ngay khi đến. Nó thức dậy mỗi `POLL_INTERVAL` = 60 giây, truy vấn Indexer rồi ghép. Vì vậy độ trễ của lớp 3 phụ thuộc chủ yếu vào việc sự kiện rơi vào đâu trong chu kỳ. Đây là đánh đổi có chủ đích, ghi ở dòng hạn chế thứ hai.
  >
  > Giới hạn: mốc gửi chỉ chính xác tới giây và mới có một lần đo. Vì vậy chưa tính được trung bình hay phân vị (giá trị mà phần lớn các lần đo nằm dưới). Nếu hội đồng hỏi MTTD trung bình, bạn nói rõ chỉ có một mẫu. Lớp 1–2 thì gần thời gian thực: alert 100141 và active response xảy ra ngay khi sự kiện đến (mục 4.3, 4.7).

- [ ] Unit test 8/8 rồi 9/9; `test_rules.sh` 14 dòng, 12 dòng đúng kỳ vọng (NOTOK, FAILED_OK ra 100103, comment trong script ghi sai); `negative_rule_test.sh` 18/18 (lần chạy tối Chủ nhật 17/18 do bài test phụ thuộc giờ, đã sửa).

  **Giải thích:**
  > Mục này gồm ba loại kiểm thử ở tầng thấp hơn Recall.
  >
  > **Unit test** (kiểm thử đơn vị) kiểm tra từng hàm của engine tương quan bằng dữ liệu giả, không cần Indexer. Tệp `correlation/tests/test_engine.py` có 8 test: nạp luật, dịch hậu tố range, threshold, distinct, thứ tự sequence, ổn định `_id` và `first_seen`. Ngày 20/11/2026 đạt 8/8 trong 0,38 giây. Sau khi sửa bộ lọc đăng nhập ngoài giờ, thêm test thứ 9 `test_dang_nhap_thanh_cong_gom_ca_ngoai_gio`, đạt 9/9.
  >
  > **`scripts/test_rules.sh`** đưa 14 dòng log mẫu qua `wazuh-logtest` (công cụ cho xem một dòng log được decode và khớp luật nào). 12 dòng ra đúng luật ghi trong comment. Hai dòng `result=NOTOK` và `result=FAILED_OK` ra 100103 (AUTH đã decode, không bất thường). Kết quả này đúng thiết kế, vì điều cần kiểm là chúng không được ra 100110 hay 100111. Chỗ sai là comment trong script ghi kỳ vọng 100101.
  >
  > **`scripts/negative_rule_test.sh`** là kiểm thử âm tính: kiểm tra luật **không** kích hoạt khi không nên. Ví dụ `rows=9999` không được thành 100131, `role=viewer` không được thành 100141. Ngày 20/11 đạt 18/18. Tối Chủ nhật 22/11 chạy lại chỉ được 17/18, vì chính bài test giả định đăng nhập thành công luôn là 100110. Bài test được sửa để chấp nhận 100110/100122/100123, kể cả trong các ca must_not, rồi đạt 18/18.
  >
  > Bộ ca này chỉ phủ 4 nhóm lỗi đã gặp. Nó không chứng minh hết lỗi (mục 4.4).


### Cảnh báo giả và tài nguyên

- [ ] FP lần 1: cửa sổ 734,36 giờ ≈ 30,6 ngày (18/10 – 18/11), 0 alert tương quan.

  **Giải thích:**
  > Phép đo FP lần 1 trả lời câu hỏi: khi không có tấn công, lớp tương quan có báo nhầm không.
  >
  > Cửa sổ đo từ 20:40:10 ngày 18/10/2026 đến 11:01:59 ngày 18/11/2026, dài 734,36 giờ ≈ 30,6 ngày (`data/results/fp-window.txt`). Mốc đầu đặt sau sự cố đầy đĩa ngày 18/10. Mốc cuối chốt ngay trước Recall lần 2 (11:03), vì cửa sổ FP và lần chạy tấn công không được chồng lên nhau. Nếu chồng, không còn phân biệt được alert nào là FP. Nền lành tính gồm app-logger trong erp01 và agent của ba endpoint.
  >
  > Kết quả: 0 alert tương quan, nên FP/ngày = 0,0 và FP/ngày/endpoint = 0,00. Để đối chiếu, cùng cửa sổ có 0 alert Wazuh mức ≥ 10.
  >
  > Có hai giới hạn. Thứ nhất, log nền do chính đồ án sinh ra, chưa phải lưu lượng thật. Thứ hai, endpoint thiếu tzdata (gói dữ liệu múi giờ) nên log nền lệch 7 giờ. Mỗi ngày làm việc có 64–110 lần đăng nhập lành tính bị gắn 100122 thay vì 100110. Bộ luật lúc đó chưa dùng 100122, nên FP = 0 chỉ đúng với bộ luật đó. Khi 100122/100123 được đưa vào lớp 3 ngày 20/11, phải đo lại. Đó là lý do có FP lần 2 và lần 3 (mục 4.5).

- [ ] FP lần 2: phát lại bộ luật đã sửa bằng `replay_fp.py` trên cùng cửa sổ, 0. Script được đối chiếu trước trên 4 giờ có tấn công, ra đúng 10 finding như correlator thật.

  **Giải thích:**
  > Sau khi sửa bộ luật ngày 20/11, cần biết bản sửa có sinh cảnh báo giả mới không. Chờ thêm 30 ngày thì quá lâu. Đồ án dùng **`scripts/replay_fp.py`** để phát lại bộ luật mới trên đúng cửa sổ 734,36 giờ cũ.
  >
  > Cách script làm việc:
  > - Nó gọi chính `CorrelationEngine` và `load_rules` trong thư mục `correlation/`, tức cùng mã với correlator thật.
  > - Correlator thật chỉ quét khoảng [hiện tại trừ cửa sổ luật, hiện tại]. Script giả lập mốc “hiện tại” lùi về quá khứ, rồi tiến từng bước 60 giây (bằng `POLL_INTERVAL`) qua cả cửa sổ.
  > - Finding được gom theo `_id` tất định, nên một finding thấy ở nhiều bước chỉ đếm một lần, giống correlator thật.
  > - Script không ghi gì vào Indexer.
  >
  > Trước khi dùng, script được đối chiếu trên 4 giờ có tấn công ngày 20/11/2026. Nó ra đúng 10 finding, cùng luật và cùng đối tượng với correlator khi chạy thật. Sau đó phát lại trên cửa sổ cũ cho **0 finding** cho cả 7 luật (`data/results/fp-replay-2026-11-22.txt`). Cửa sổ này chứa khoảng 1.900 lần đăng nhập lành tính mang 100122, nên điều kiện còn nặng hơn log nền đúng giờ.
  >
  > Giới hạn: script chỉ chạy lại lớp 3 trên alert lớp 1–2 đã có sẵn trong index. Nếu sửa decoder hay luật Wazuh thì phát lại không phản ánh được thay đổi đó (mục 4.5).

- [ ] FP lần 3: 77 giờ trên log nền đúng giờ (23 – 26/11), 0.

  **Giải thích:**
  > FP lần 3 là phép đo trực tiếp đầu tiên của bộ luật đã sửa trên **log nền đúng giờ**. Trước đó, ngày 22/11/2026, endpoint được cài tzdata nên app-logger sinh log đúng giờ Việt Nam.
  >
  > Cửa sổ mở từ 03:00 ngày 23/11, hơn 2 giờ sau lần thử active response cuối, để alert của lần thử không lẫn vào. Script đo chạy tự động lúc 08:00 ngày 26/11. Cửa sổ dài 77,00 giờ (`data/results/fp-window-2.txt`).
  >
  > Kết quả:
  > - 0 alert tương quan;
  > - 0 alert lớp 1–2 mức ≥ 10;
  > - 0 alert 100122 trên log nền, tức lỗi lệch giờ đã hết.
  >
  > Tệp `baseline-2.txt` cho thấy log nền vẫn có hoạt động: ngày 23, 24, 25/11 lần lượt 178, 192 và 225 alert lớp 1–2, trong đó 138–178 alert là đăng nhập bình thường 100110.
  >
  > Phép đo này quan trọng vì nó đo đúng bộ luật đang chạy, trên đúng loại log mà bộ luật được thiết kế cho. Giới hạn: chỉ khoảng ba ngày làm việc, và log nền vẫn do đồ án tự sinh. Buổi demo lúc 09:00 cùng ngày được lập lịch chờ phép đo này xong mới chạy, để hai việc không chồng nhau (mục 4.5).

- [ ] FP lần 4: 101,5 giờ (26 – 30/11), 0. Cuối tuần không có log nền nên kết quả cuối tuần ít ý nghĩa.

  **Giải thích:**
  > FP lần 4 bổ sung trường hợp cuối tuần. Cửa sổ liên tục từ 11:30 ngày 26/11 đến 17:00 ngày 30/11/2026, dài 101,5 giờ. Mốc đầu cách buổi demo tấn công hơn 2 giờ. Cửa sổ gồm hai ngày làm việc 26–27/11, trọn hai ngày cuối tuần 28–29/11 và thứ Hai 30/11.
  >
  > Kết quả: 0 alert tương quan trên toàn cửa sổ (`data/results/fp-window-3.txt`). Riêng 48 giờ cuối tuần cũng cho 0 (`fp-window-3-cuoituan.txt`).
  >
  > Tuy nhiên, **kết quả cuối tuần ít ý nghĩa**. Tệp `baseline-3.txt` cho thấy lớp 1–2 có 99, 227 và 181 alert vào ngày 26, 27 và 30/11, nhưng 0 alert vào 28 và 29/11. app-logger không mô phỏng hoạt động thứ Bảy, Chủ nhật. Trong đợt đo 30 ngày trước, khoảng 12 alert mỗi ngày cuối tuần chủ yếu là cảnh báo rootcheck giả của luật 510, nay đã bị luật 100300 lọc.
  >
  > Vì lớp 1–2 không có gì, lớp 3 cũng không có gì để xét. Phép đo chỉ xác nhận hệ thống không tự sinh cảnh báo khi không có hoạt động. Nó chưa kiểm tra trường hợp nhân viên đăng nhập hợp lệ vào cuối tuần, tức alert 100123. Khi trình bày, bạn nên tự nói giới hạn này trước (mục 4.5).

- [ ] Tài nguyên: RAM 2,6 – 3,1 GB trên 7,9 GB; heap tối đa 79%; đĩa 44% lên 55%; 0 lần khởi động lại; 398 KB/ngày; 90 ngày ≈ 35 MB (3 endpoint) và ≈ 0,6 GB (50 endpoint) là ngoại suy, không phải số đo.

  **Giải thích:**
  > Mục này trả lời: hệ thống có chạy ổn định trên một VPS rẻ không, và log chiếm bao nhiêu chỗ.
  >
  > Độ ổn định lấy từ `scripts/health_snapshot.sh`, chụp trạng thái mỗi 30 phút trong 30,8 ngày (`data/results/health-summary.txt`):
  > - 1.480/1.479 điểm đo, độ sẵn sàng 100%, không mất điểm đo nào quá 45 phút;
  > - 0 lần container khởi động lại;
  > - RAM dùng 2,6–3,1 GB trên 7,9 GB;
  > - heap Indexer (vùng nhớ của Java, giới hạn 1 GB) cao nhất 79%;
  > - đĩa tăng từ 44% lên 55%.
  > Lần duy nhất số agent dưới 3 là sự cố đầy đĩa ngày 18/10, trước cửa sổ đo.
  >
  > Dung lượng tính theo kích thước index từng ngày: trung bình **398 KB/ngày**. Ngày làm việc khoảng 207 alert ≈ 506 KB, ngày cuối tuần khoảng 12 alert ≈ 100 KB.
  >
  > Hai con số 90 ngày ≈ 35 MB (3 endpoint) và ≈ 0,6 GB (50 endpoint) là **ngoại suy tuyến tính**, không phải số đo. Mẹo nhớ: 398 KB × 90 ≈ 35 MB, rồi nhân 50/3 ≈ 0,6 GB. Ngoại suy này chưa tính FIM realtime, SCA, syscollector trên máy thật, nên máy thật có thể sinh nhiều hơn.
  >
  > Hội đồng có thể hỏi vì sao đĩa tăng 11% (khoảng 5 GB trên 46 GB) mà alert 30 ngày chỉ khoảng 12 MB. Báo cáo chưa tách nguồn tăng này, nên bạn nên kiểm tra trước khi bảo vệ (mục 4.6).


### So sánh và phản biện

- [ ] 44 alert lớp 1–2 (22 alert mức ≥ 10) thành 7 alert lớp 3. Bốn giá trị: bớt số dòng phải đọc, có thứ tự và ngữ cảnh, bắt được hành vi luật đơn bỏ sót, nối nhiều nguồn log.

  **Giải thích:**
  > Mục 4.7 so sánh cùng một luồng sự kiện khi chỉ có lớp 1–2 và khi có thêm lớp 3. Lớp 1–2 là ruleset Wazuh cộng luật tự viết. Lớp 3 là engine tương quan.
  >
  > Bảng 4.4: 5 kịch bản sinh **44 alert lớp 1–2**, trong đó 22 alert mức ≥ 10. Lớp 3 thu lại còn **7 alert**. Số liệu lấy từ lần Recall 18/11; riêng hàng `full` lấy từ lần demo 20/11.
  >
  > Bốn giá trị, mỗi giá trị có ví dụ:
  > - **Bớt số dòng phải đọc.** Kịch bản `full` có 17 dòng rời rạc (Hình 4.2), lớp 3 thay bằng 3 dòng (Hình 3.3).
  > - **Có thứ tự và ngữ cảnh.** Lớp 1–2 có 100120 (nghi brute force) và 100131 (xuất hàng loạt) nhưng không nói chúng liên quan. `account_takeover_to_exfil` khẳng định cùng tài khoản nvhung bị dò mật khẩu, bị đăng nhập rồi bị dùng để xuất dữ liệu trong một giờ.
  > - **Bắt được hành vi luật đơn bỏ sót.** Kịch bản `impossible-travel` chỉ sinh 4 alert mức 3. Lớp 3 đếm được 4 IP khác nhau của một tài khoản trong 15 phút. Luật Wazuh không đếm được số giá trị khác nhau.
  > - **Nối nhiều nguồn log.** `scan_then_login_attempt` ghép log firewall (100220) với log ERP qua cùng IP nguồn.
  >
  > Giới hạn: lớp 3 bổ sung cho lớp 1–2, không thay thế. Alert 100141 và active response vẫn chạy ở lớp 1–2. Lớp 3 cũng chỉ thấy những gì lớp 1–2 gắn đúng `rule.id`, như 3 FN của lần 1 (mục 4.7).

- [ ] A. Bão đăng nhập lành tính: 400 sự kiện, lớp 3 sinh 0.

  **Giải thích:**
  > Tình huống A kiểm tra hệ thống có báo nhầm khi lưu lượng lành tính tăng đột biến không. Ví dụ đời thường: sáng thứ Hai cả công ty cùng đăng nhập, nhiều người gõ sai mật khẩu một lần.
  >
  > Cách tạo: `benign_traffic.py --storm` cho 200 nhân viên, mỗi người sai mật khẩu 1 lần rồi đăng nhập được. Tổng 400 sự kiện trong 100 giây, ngày 20/11/2026.
  >
  > Kết quả (`data/results/phanbien-2026-11-20.log`, Bảng 4.6):
  > - Lớp 1–2: 400 alert, gồm 200 × 100111 và 200 × 100110; 0 alert mức ≥ 10.
  > - Lớp 3: 0 alert.
  >
  > Vì sao không có gì: các luật tấn công đăng nhập đều cần nhiều lần thất bại trên cùng một đối tượng. Ví dụ `account_takeover_to_exfil` cần ít nhất 3 lần 100111 của cùng tài khoản. Ở đây mỗi người chỉ sai một lần, nên không luật nào đạt ngưỡng. Lớp 1–2 cũng không có alert 100120 hay 100121 nào.
  >
  > Ý nghĩa: nhiều người khác nhau cùng sai một lần không bị coi là tấn công. Giới hạn: kịch bản bão do đồ án tự viết. Nó chưa thử các mẫu lành tính khó hơn, ví dụ nhiều người dùng chung một IP NAT; trường hợp này chưa kiểm chứng trong dự án (mục 4.8).

- [ ] B1. Né ngưỡng: lớp 2 bị né hết, nhưng `account_takeover_to_exfil` vẫn bắt được vì ghép theo tài khoản và chỉ cần 3 lần thất bại trong 1 giờ. Đây là bằng chứng mạnh nhất cho giá trị của lớp 3.

  **Giải thích:**
  > Tình huống B1 giả định kẻ tấn công đọc được ngưỡng trong mã nguồn và cố tình chạy dưới mọi ngưỡng.
  >
  > Cách tạo: `evade_thresholds.py --mode evade`. Dò mật khẩu ketoan1 5 lần trong 104 giây, đổi IP sau mỗi 2 lần. Đăng nhập thành công từ IP thứ tư. Xuất dữ liệu 4 lần, mỗi lần 9.999 dòng. Tổng 10 sự kiện.
  >
  > Lớp 2 bị né hết:
  > - 100120 (brute force) không kích hoạt vì IP đổi liên tục;
  > - 100121 (rải mật khẩu) không kích hoạt vì chỉ có 1 tài khoản;
  > - 100131 không kích hoạt vì 9.999 < 10.000 dòng;
  > - `mass_data_export_by_user` không kích hoạt vì 4 < 5 lần;
  > - `brute_force_then_success` không kích hoạt vì bước đầu cần 100120/100121.
  >
  > Nhưng **`account_takeover_to_exfil [ketoan1]`** vẫn kích hoạt, mức critical, lúc 11:59:47, 24 giây sau lần xuất đầu. Lý do nằm ở thiết kế luật:
  > - ghép theo tài khoản (`data.dstuser`), nên đổi IP không giúp gì;
  > - bước một chỉ cần 3 lần 100111 trong cửa sổ 1 giờ;
  > - bước ba nhận cả 100130, tức mọi lần xuất, không cần vượt 10.000 dòng.
  >
  > Đây là bằng chứng mạnh nhất cho giá trị của lớp 3: kẻ tấn công né được từng ngưỡng đơn, nhưng khó né một chuỗi hành vi. Giới hạn: nếu giãn các bước ra quá một giờ thì luật này cũng bị né. Nhận định này suy từ cửa sổ 3600 giây, chưa được kiểm chứng bằng thực nghiệm (mục 4.8).

- [ ] B2. Vượt ngưỡng: cả hai lớp đều bắt được.

  **Giải thích:**
  > Tình huống B2 là ca đối chứng cho B1. Hành vi giống hệt nhưng chạy dồn dập, vượt mọi ngưỡng.
  >
  > Cách tạo: `evade_thresholds.py --mode loud`. 8 lần sai mật khẩu ketoan1 trong 8 giây từ cùng IP 203.0.113.10, đăng nhập thành công, rồi 6 lần xuất dữ liệu, mỗi lần từ khoảng 12.000 đến 37.000 dòng. Tổng 15 sự kiện trong 15 giây.
  >
  > Kết quả:
  > - Lớp 1–2: 15 alert, 7 alert mức ≥ 10 (100120 × 1, 100131 × 6).
  > - Lớp 3: `brute_force_then_success [203.0.113.10]` mức critical và `mass_data_export_by_user [ketoan1]`.
  >
  > Cả hai lớp đều bắt được. Đặt B1 cạnh B2 cho thấy phát hiện dựa trên ngưỡng phụ thuộc vào tốc độ của kẻ tấn công. Cùng một hành vi, chạy nhanh thì lớp 2 báo, chạy chậm thì lớp 2 im.
  >
  > Một chi tiết phụ: active response (Wazuh tự chạy lệnh chặn IP) được kích hoạt, nhưng lúc đo chưa chặn được vì container thiếu iptables. Lỗi này đã sửa ngày 22/11/2026 (mục 2.5.4, 4.8).

- [ ] C. Nội gián chậm 60 ngày: không bắt được vì cửa sổ dài nhất chỉ 2 giờ. Ngưỡng tuyệt đối cũng không giải quyết được (ketoantruong chỉ đứng thứ 4); hướng đúng là baseline theo từng người dùng.

  **Giải thích:**
  > Tình huống C mô phỏng nội gián lấy dữ liệu chậm: tài khoản ketoantruong mỗi ngày làm việc xuất 1 báo cáo 300–900 dòng, trong giờ hành chính, kéo dài 60 ngày.
  >
  > Cách tạo: `slow_insider.py --inject` tiêm thẳng 88 alert giả lập vào một index riêng, trải đều 60 ngày, tổng 26.341 dòng dữ liệu. Sau đó chạy `--analyze`, rồi `--cleanup` xoá index này.
  >
  > Kết quả: **không luật nào phát hiện**. Từng lý do:
  > - 100131 cần ≥ 10.000 dòng một lần;
  > - `mass_data_export_by_user` cần 5 lần trong 30 phút;
  > - không có đăng nhập ngoài giờ, không có nhiều IP, không có dò mật khẩu.
  > Sâu hơn, cửa sổ dài nhất của mọi luật là 7.200 giây (2 giờ). Hành vi trải 60 ngày nằm ngoài tầm nhìn của mọi luật. Đây là giới hạn kiến trúc, chỉnh ngưỡng không giải quyết được.
  >
  > Script đề xuất luật đếm tích luỹ 60 ngày, ngưỡng 30 lần. Nhưng bảng đếm cho thấy ketoan1 155 lần, ttmai 57, lvminh 56, rồi mới tới ketoantruong 44, và nvhung 30. **ketoantruong chỉ đứng thứ 4.** Ngưỡng tuyệt đối sẽ báo cả những người xuất dữ liệu nhiều vì công việc. Lưu ý: dòng chữ trong log script nói tài khoản nội gián “sẽ nổi bật ngay”, nhưng chính số liệu của nó không ủng hộ câu đó.
  >
  > Hướng đúng là **baseline theo từng người dùng**: so mỗi người với lịch sử của chính họ, và báo khi một người xuất nhiều hơn hẳn mức thường ngày của chính người đó. Kiểu luật này mới là đề xuất, chưa được cài đặt (mục 4.8, Hướng phát triển).

- [ ] Giới hạn của phương pháp (4.9): kiểm chứng vòng tròn, 3 endpoint, Recall phụ thuộc giờ chạy, MTTD mới đo một lần, nhánh Windows chưa kiểm chứng.

  **Giải thích:**
  > Mục 4.9 tự nêu năm giới hạn của phương pháp đánh giá. Bạn nên thuộc cả năm.
  >
  > - **Kiểm chứng vòng tròn.** Cùng một người viết kịch bản tấn công, viết luật phát hiện và viết danh sách alert kỳ vọng. Giống như tự ra đề rồi tự chấm bài. Recall 100% vì vậy chỉ chứng minh chuỗi xử lý thông suốt: log đi qua decoder, luật, Indexer, correlator và ra đúng alert. Nó không đo được năng lực bắt tấn công thật, vì kẻ tấn công thật không đi theo kịch bản. Tình huống B1 cho thấy chỉ cần đổi nhịp là lớp 2 mất tác dụng.
  > - **Quy mô 3 endpoint container**, trong khi SMB thật có 20–50 máy.
  > - **Recall phụ thuộc giờ chạy.** Lần 1 (Chủ nhật) và lần 2 (thứ Tư) không cùng điều kiện. Chênh lệch 3/6 và 6/6 là khoảng trống của bộ luật lộ ra theo giờ chạy.
  > - **MTTD mới đo một lần**, chưa có trung bình hay phân vị.
  > - **Nhánh Windows chưa kiểm chứng.** Các ID luật Windows của Wazuh trong luật tương quan (ví dụ 60106, 60122) chưa gặp log thật. Nhánh SSH thì đã có log thật từ cuộc tấn công attacker vào fs01 ngày 22/11 và 26/11.
  >
  > Khi hội đồng nhắc tới bất kỳ con số nào trong Chương 4, bạn nên chủ động kèm điều kiện đo. Tự nói giới hạn trước thường thuyết phục hơn để hội đồng chỉ ra.


### Tự kiểm tra

- [ ] "FP = 0 có phải hệ thống hoàn hảo không?" *(Gợi ý: Nhắc điều kiện đo: log nền tự sinh, 3 máy, cuối tuần không có hoạt động.)*

  <details><summary>Trả lời mẫu</summary>

  > Không. FP = 0 chỉ có nghĩa là trong điều kiện đo của đồ án, lớp tương quan không báo nhầm lần nào.
  >
  > Điều kiện đó khá hẹp. Log nền do app-logger của chính đồ án sinh ra, chưa phải lưu lượng thật của doanh nghiệp. Hệ thống chỉ có 3 endpoint container. Cuối tuần app-logger không sinh hoạt động, nên 48 giờ cuối tuần cho 0 chỉ vì không có gì để xét. Doanh nghiệp thật còn có tác vụ sao lưu, script quản trị, nhân viên làm thêm cuối tuần, nhiều người dùng chung IP. Những thứ này có thể chạm ngưỡng.
  >
  > Điều FP = 0 nói được là: ngưỡng không quá thấp so với hoạt động bình thường mô phỏng, và cả bão 400 đăng nhập lành tính cũng không sinh cảnh báo. Vì vậy kiến nghị của đồ án là chạy hai tuần ở chế độ quan sát để hiệu chỉnh ngưỡng trước khi áp dụng thật (mục 4.5, 4.9, Kiến nghị 5).

  </details>

- [ ] "Recall 100% trên kịch bản tự viết thì chứng minh được gì?" *(Gợi ý: Mục 4.9.)*

  <details><summary>Trả lời mẫu</summary>

  > Nó chứng minh chuỗi xử lý thông suốt, chưa chứng minh hệ thống bắt được tấn công thật.
  >
  > Lý do là kiểm chứng vòng tròn. Em tự viết kịch bản tấn công, tự viết luật, tự liệt kê alert kỳ vọng. Kịch bản và luật được viết khớp nhau, nên đạt 100% là điều dễ hiểu. Phép đo xác nhận được từng khâu chạy đúng từ đầu tới cuối: log vào manager, decoder bóc tách, luật gán đúng ID, alert vào Indexer, correlator ghép đúng chuỗi.
  >
  > Phép đo vẫn có giá trị. Lần 1 chỉ đạt 3/6 và nhờ đó em tìm ra lỗi thật: luật tương quan không nhận đăng nhập ngoài giờ. Ngoài ra có hai bằng chứng ra khỏi vòng tròn một phần: tấn công SSH thật từ attacker vào fs01, và tình huống né ngưỡng B1 mà lớp 3 vẫn bắt được. Để đánh giá khách quan hơn cần kịch bản do người khác viết (mục 4.9).

  </details>

- [ ] Vì sao kết quả của `replay_fp.py` đáng tin? *(Gợi ý: Mục 4.5.)*

  <details><summary>Trả lời mẫu</summary>

  > Vì nó dùng chính engine của correlator và đã được đối chiếu với correlator thật trước khi dùng.
  >
  > Cụ thể có ba lý do. Thứ nhất, `replay_fp.py` import `CorrelationEngine` và `load_rules` từ thư mục `correlation/`, nên logic ghép là cùng một mã. Thứ hai, script đi qua cửa sổ từng bước 60 giây, bằng chu kỳ quét thật, và gom finding theo `_id` tất định như correlator, nên không đếm trùng. Thứ ba, trên 4 giờ có tấn công ngày 20/11/2026, script cho đúng 10 finding, cùng luật và cùng đối tượng với correlator chạy thật.
  >
  > Kết quả phát lại là 0 finding trong 734,36 giờ, dù cửa sổ có khoảng 1.900 đăng nhập lành tính mang 100122. Script cũng không ghi gì vào Indexer.
  >
  > Giới hạn: nó chỉ chạy lại lớp 3 trên alert lớp 1–2 có sẵn. Vì vậy em còn đo trực tiếp 77 giờ trên log nền đúng giờ để bổ sung (mục 4.5).

  </details>


---

## Tầng 9. Kết luận, hạn chế, kiến nghị

*Phần Kết luận và kiến nghị.*

Tầng này đi qua phần Kết luận và kiến nghị ở cuối báo cáo. Phần này ngắn nhưng thường mở đầu hoặc kết thúc buổi hỏi. Hội đồng hay hỏi ba câu: em đóng góp gì ngoài việc cài sản phẩm có sẵn, hệ thống còn hạn chế gì, và muốn đưa vào doanh nghiệp thật thì phải làm gì.

Tầng có bốn mục: đóng góp riêng, bảng hạn chế, hướng phát triển và tám việc bắt buộc trước khi áp dụng. Mỗi ý ở đây đều nối về một kết quả hoặc một lỗi đã gặp ở Chương 3, Chương 4.

Đọc xong, bạn phải tự nói được đóng góp của mình bằng ví dụ cụ thể, kể được hạn chế mà không né tránh, và giải thích được vì sao mỗi kiến nghị là cần thiết.

**Đọc gì:**

- Báo cáo phần Kết luận và kiến nghị

### Phải nói được

- [ ] Đóng góp riêng: hai lớp tự viết, và tri thức về Wazuh có được qua thử–sai: `prematch`, luật gốc không để level 0, so khớp không neo là so khớp chuỗi con, `os_regex` không hiểu `[1-9]`, `<time>` theo UTC, luật anh em xét theo level giảm dần.

  **Giải thích:**
  > Đóng góp riêng là phần đồ án tự làm, vượt trên việc cấu hình Wazuh có sẵn. Có hai lớp tự viết và một khối tri thức.
  >
  > **Hai lớp tự viết:**
  > - Decoder và luật cho ứng dụng ERP nội bộ: 1 decoder cha, 4 decoder con, 25 luật, kèm cơ chế báo khi decoder không còn bóc tách được log.
  > - Engine tương quan bằng Python (671 dòng, 7 tệp), ba kiểu luật threshold, distinct, sequence, bảy luật chuỗi tấn công. Nó làm được hai việc luật Wazuh không làm được: ghép nhiều loại sự kiện theo thứ tự, và đếm số giá trị khác nhau của một trường.
  >
  > **Tri thức Wazuh có được qua thử–sai** (Bảng 3.4):
  > - Decoder con thiếu `<prematch>` thì chỉ decoder con đầu tiên chạy.
  > - Luật gốc để level 0 thì sự kiện không được lưu để đếm tần suất, nên 100220 không kích hoạt. Sửa bằng cách đặt 100200 level 2.
  > - So khớp không neo là so khớp chuỗi con: `NOTOK` chứa `OK` nên bị coi là đăng nhập thành công. Sửa bằng neo `^OK$`.
  > - `os_regex` không hiểu lớp ký tự `[1-9]`, nên `rows=00012` bị báo xuất hàng loạt. Sửa bằng `type="pcre2"`.
  > - `<time>` so theo giờ UTC, gây 469 cảnh báo ngoài giờ sai. Sửa bằng cách trừ 7 giờ.
  > - Luật anh em (cùng cha) được thử theo level giảm dần, nên 100101 nuốt log đăng nhập hợp lệ. Sửa bằng cách hạ level 100101.
  >
  > Khi hội đồng hỏi đóng góp, bạn nêu hai lớp trước, rồi lấy một hai lỗi trên làm ví dụ.

- [ ] Mười ba dòng hạn chế. Hai dòng đầu là đánh đổi có chủ đích (không HA, tương quan theo chu kỳ); ba dòng cuối đã sửa (bộ lọc 100110, active response, tzdata).

  **Giải thích:**
  > Bảng hạn chế trong phần Kết luận liệt kê từng hạn chế kèm ảnh hưởng và hướng khắc phục. Bảng hiện có **13 dòng**, chia ba nhóm.
  >
  > **Đánh đổi có chủ đích** (hai dòng đầu), để đạt mục tiêu một người vận hành trên phần cứng phổ thông:
  > - Một node, không HA (high availability, có máy dự phòng): máy chủ hỏng thì mất giám sát.
  > - Tương quan chạy theo chu kỳ 60 giây: alert tương quan trễ tối đa một chu kỳ.
  >
  > **Việc chưa làm:**
  > - điều kiện thứ tự của sequence còn lỏng;
  > - chưa có ISM (chính sách tự xoá index cũ);
  > - ManagerSink và luật 100901–100903 chưa bật;
  > - email cảnh báo đang tắt;
  > - correlator tắt xác minh chứng chỉ, dùng tài khoản quản trị;
  > - chưa có threat intelligence;
  > - độ phủ ATT&CK hẹp;
  > - ứng dụng ERP là mô phỏng.
  >
  > **Đã sửa trong quá trình đánh giá** (ba dòng cuối):
  > - luật tương quan chỉ nhận 100110: sửa 20/11, đo lại ngoài giờ đạt 6/6;
  > - active response chỉ chặn trong container: sửa 22/11, chặn được nhưng vẫn chỉ trong container, khi áp dụng thật cần đưa lên firewall biên;
  > - log nền lệch giờ do thiếu tzdata: sửa 22/11, đo lại 77 giờ cho 0 alert tương quan.
  >
  > Khi trình bày, bạn nói rõ nhóm nào là lựa chọn, nhóm nào là việc còn dở. Hội đồng đánh giá cao việc tự nêu hạn chế cụ thể.

- [ ] Hướng phát triển: nhiều node, luật baseline, threat intelligence và SOAR, log Windows và cloud, đưa test vào CI.

  **Giải thích:**
  > Hướng phát triển là các việc làm tiếp nếu đồ án được mở rộng. Mỗi hướng trả lời một hạn chế cụ thể:
  > - **Cụm nhiều node**, kèm sao lưu định kỳ và quy trình khôi phục đã diễn tập. Trả lời hạn chế một node, không HA.
  > - **Luật baseline** (so mỗi người dùng với hành vi bình thường của chính họ). Trả lời tình huống C, nội gián chậm 60 ngày mà hệ thống không bắt được.
  > - **Threat intelligence** (nguồn danh sách IP, mã băm độc đã biết) và **SOAR** (tự động phản ứng theo playbook, tức kịch bản xử lý viết sẵn). Trả lời hạn chế chưa làm giàu dữ liệu và phản ứng còn thủ công.
  > - **Log Windows Security Event và log cloud.** Trả lời độ phủ ATT&CK hẹp và nhánh Windows chưa kiểm chứng.
  > - **Đưa test vào CI** (continuous integration: tự chạy test mỗi lần sửa mã), gồm `negative_rule_test.sh` và unit test, thêm test cho `rules.py`, `sinks.py`, `indexer.py`. Trả lời rủi ro lỗi cũ quay lại khi sửa luật.
  >
  > Mẹo nhớ: mỗi hướng phát triển ghép với một hạn chế hoặc một kết quả âm tính ở Chương 4. Khi hội đồng hỏi bước tiếp theo, bạn chọn baseline trước vì nó gắn với kết quả thực nghiệm rõ nhất.

- [ ] Tám việc bắt buộc trước khi áp dụng thật: đổi mật khẩu và chứng chỉ, thu hẹp `allowed-ips`, quyền tối thiểu cho correlator, bật email, quan sát 2 tuần, ISM và sao lưu, đo Recall cả ngoài giờ, đưa active response lên firewall biên.

  **Giải thích:**
  > Đây là tám việc bắt buộc trước khi đưa hệ thống vào một doanh nghiệp thật (mục 5 phần Kết luận). Mỗi việc có lý do từ chính đồ án:
  > - **Đổi toàn bộ mật khẩu mặc định và sinh lại chứng chỉ.** Các script trong mã nguồn có sẵn giá trị mặc định cho tài khoản Indexer, nên ai đọc mã cũng biết.
  > - **Thu hẹp mạng.** Chỉ bind cổng Indexer và API vào 127.0.0.1. Thu hẹp `allowed-ips` của syslog; hiện `ossec.conf` cho phép cả ba dải mạng riêng 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16.
  > - **Quyền tối thiểu cho correlator** và bật xác minh chứng chỉ. Hiện nó dùng tài khoản quản trị và `INDEXER_VERIFY_CERTS` là `false`.
  > - **Bật email hoặc webhook** cho alert critical, xác định người nhận. Hiện kênh duy nhất là dashboard.
  > - **Quan sát 2 tuần** để hiệu chỉnh ngưỡng và lập danh sách loại trừ tác vụ tự động. FP = 0 mới đo trên log tự sinh.
  > - **Chính sách lưu trữ (ISM) và lịch sao lưu**, để index không tăng tới khi đầy đĩa.
  > - **Đo Recall cả ngoài giờ và cuối tuần**, vì lần 1 cho thấy kết quả phụ thuộc thời điểm chạy.
  > - **Đưa active response lên firewall biên** hoặc agent trên máy chủ thật. Trong lab, lệnh chặn chỉ có hiệu lực trong container.
  >
  > Mẹo nhớ: bốn việc đầu là bảo mật cho chính hệ thống giám sát, bốn việc sau là vận hành và đo lường.


---

## Tầng 10. Các con số phải thuộc

*Tích khi nhớ được con số và nói được nó đo cái gì.*

Tầng này gom các con số mà hội đồng hay hỏi lại. Mỗi con số đi kèm ba điều: nó đo cái gì, đo bằng công cụ nào, và nằm ở đâu trong báo cáo hoặc trong thư mục `data/results/`. Bạn cần thuộc vì nói sai một con số dễ làm hội đồng nghi cả phần đo đạc.

Hãy nhớ luôn cả điều kiện đo đi kèm. FP đo trên log nền do chính đồ án sinh. Recall đo trên kịch bản do chính đồ án viết. Quy mô chỉ có 3 endpoint container.

Đọc xong tầng này, bạn phải nói được mỗi con số từ đâu ra, mở được đúng tệp kết quả để chỉ cho hội đồng, và tách được các cặp số dễ lẫn như 30,6 ngày với 30,8 ngày, hay 3/6 với 6/6.

### Con số và nguồn

- [ ] **Wazuh 4.9.2**, 4 container, 3 endpoint + attacker *(Quy mô hệ thống. Nguồn: Bảng 2.1)*

  **Giải thích:**
  > Đây là quy mô hệ thống (Bảng 2.1, Bảng 3.1). Wazuh là bộ phần mềm SIEM mã nguồn mở; đồ án dùng đúng bản 4.9.2.
  >
  > Bốn container (gói phần mềm chạy cô lập trong Docker) là `wazuh.manager` (nhận và phân tích log), `wazuh.indexer` (OpenSearch, lưu alert), `wazuh.dashboard` (giao diện web) và `correlator` (engine tương quan tự viết). Ba endpoint là `erp01`, `fs01`, `pc01`, mỗi máy cài agent. Máy thứ tư là `attacker`, chỉ dùng khi diễn tập tấn công và không cài agent. Tất cả chạy trên một VPS.
  >
  > Mẹo nhớ: 4 + 3 + 1.

- [ ] **1514 / 1515 / 514 / 9200 / 443 / 55500** *(Các cổng. Nguồn: Bảng 2.1, Bảng 3.5)*

  **Giải thích:**
  > Đây là các cổng mạng của hệ thống (Bảng 2.1, Bảng 3.5):
  > - `1514/tcp`: agent gửi sự kiện đã mã hoá.
  > - `1515/tcp`: agent đăng ký lần đầu (dịch vụ authd).
  > - `514/udp`: syslog từ firewall, router.
  > - `9200`: REST API của Indexer.
  > - `443`: dashboard, chuyển vào cổng 5601 trong container.
  > - `55500`: Wazuh API, chuyển vào cổng 55000 trong container.
  >
  > Trên VPS, bốn cổng `514`, `9200`, `443`, `55500` chỉ bind 127.0.0.1, tức chỉ nghe trên chính VPS. Cổng 1514 và 1515 bind 0.0.0.0.
  >
  > Mẹo nhớ: 151x cho agent, 514 cho syslog, ba cổng còn lại là cổng quản trị.

- [ ] **25** luật tự viết, **1 + 4** decoder, **7** luật tương quan, **3** kiểu luật *(Quy mô phần tự viết. Nguồn: `local_rules.xml`, `smb_attack_chain.yml`)*

  **Giải thích:**
  > Đây là quy mô phần tự viết.
  >
  > Tệp `custom/rules/local_rules.xml` có 25 luật Wazuh tự viết, chia bốn dải ID: 1001xx cho ERP, 1002xx cho firewall, 1003xx để tinh chỉnh luật có sẵn, 1009xx để nhận alert tương quan gửi ngược. Decoder (bộ bóc trường từ dòng log) gồm 1 decoder cha `erpapp` và 4 decoder con cho AUTH, EXPORT, PERM, TXN.
  >
  > Tệp `correlation/rules/smb_attack_chain.yml` có 7 luật tương quan thuộc 3 kiểu: threshold (đếm số lần), distinct (đếm số giá trị khác nhau), sequence (chuỗi có thứ tự).
  >
  > Mẹo nhớ: 25, 1 + 4, 7, 3.

- [ ] **671** dòng Python, **7** tệp *(Quy mô engine. Nguồn: Bảng 2.7)*

  **Giải thích:**
  > Đây là kích thước engine tương quan. Gói `siem_correlator` có 7 tệp Python, tổng 671 dòng. Bảng 2.7 kể 6 tệp có vai trò riêng (`config.py`, `indexer.py`, `rules.py`, `engine.py`, `sinks.py`, `__main__.py`); tệp thứ bảy là `__init__.py`.
  >
  > Con số cho thấy engine đủ nhỏ để một người đọc hết và giải thích được từng dòng. Engine chỉ phụ thuộc hai thư viện ngoài là `requests` và PyYAML. Phần lõi nằm ở `engine.py`. Bạn đếm lại được bằng `wc -l correlation/siem_correlator/*.py`.

- [ ] **60 giây** *(Chu kỳ quét của correlator. Nguồn: `POLL_INTERVAL`)*

  **Giải thích:**
  > 60 giây là chu kỳ quét của correlator. Giá trị đặt bằng biến môi trường `POLL_INTERVAL` trong `docker-compose.yml`; mặc định trong `config.py` cũng là 60.
  >
  > Cứ mỗi 60 giây, correlator chạy lại cả 7 luật trên cửa sổ thời gian vừa qua. Hệ quả là alert tương quan đến chậm tối đa khoảng một chu kỳ, nên MTTD đo được 52 đến 54 giây. Đây là đánh đổi có chủ đích để giữ thiết kế đơn giản, và đã ghi trong bảng hạn chế.
  >
  > Mẹo nhớ: quét mỗi 60 giây, nhưng mỗi lần nhìn lại tới 2 giờ.

- [ ] **15 phút – 2 giờ** *(Cửa sổ của luật tương quan. Nguồn: Bảng 2.8)*

  **Giải thích:**
  > Đây là độ dài cửa sổ thời gian, tức khoảng thời gian mà một luật tương quan nhìn lại (Bảng 2.8). Ngắn nhất là 15 phút (`impossible_travel`, `noisy_agent_high_severity`). Dài nhất là 2 giờ (`privilege_then_config_change`). Các luật còn lại dùng 30 phút hoặc 1 giờ.
  >
  > Luật Wazuh chỉ đếm trong 60 đến 300 giây, nên cửa sổ dài là điểm mạnh của lớp 3. Nó cũng là giới hạn: hành vi kéo dài hơn 2 giờ, như nội gián lấy dữ liệu chậm trong 60 ngày, không bắt được (mục 4.8).

- [ ] **6 lần / 120 giây**; **8 lần / 300 giây**; **15 lần / 60 giây**; **10.000 dòng** *(Ngưỡng của 100120, 100121, 100220, 100131. Nguồn: `local_rules.xml`)*

  **Giải thích:**
  > Đây là ngưỡng của bốn luật trong `local_rules.xml`. Ba luật đầu là luật tần suất, dùng thuộc tính `frequency` (số lần) và `timeframe` (số giây):
  > - `100120` dò mật khẩu: 6 lần thất bại trong 120 giây, cùng IP, cùng tài khoản.
  > - `100121` rải mật khẩu: 8 lần thất bại trong 300 giây từ một IP trên nhiều tài khoản.
  > - `100220` quét cổng: 15 lần bị firewall chặn trong 60 giây.
  > - `100131` xuất hàng loạt: xét từng dòng log, kích hoạt khi `erp.rows` từ 10.000 trở lên, so bằng regex `pcre2`.
  >
  > Mẹo nhớ: 6/120, 8/300, 15/60. Hội đồng hay hỏi về né ngưỡng; xem tình huống B1 ở mục 4.8.

- [ ] **600 giây** *(Thời gian chặn IP. Nguồn: `ossec.conf`, `active-response-2026-11-22.txt`)*

  **Giải thích:**
  > 600 giây (10 phút) là thời gian chặn IP của active response (phản ứng tự động). Khi luật `100120` hoặc `100220` kích hoạt, lệnh `firewall-drop` thêm một luật DROP vào iptables, rồi tự gỡ sau 600 giây. Cấu hình là thẻ `<timeout>600</timeout>` trong `ossec.conf`.
  >
  > Tệp `active-response-2026-11-22.txt` ghi lệnh add lúc 23:45:35 và delete lúc 23:55:36, cách nhau khoảng 600 giây. Lưu ý: nếu agent khởi động lại thì Wazuh gỡ lệnh chặn sớm hơn.

- [ ] **734,36 giờ ≈ 30,6 ngày** *(Cửa sổ đo FP đầu tiên. Nguồn: `fp-window.txt`)*

  **Giải thích:**
  > 734,36 giờ (khoảng 30,6 ngày) là độ dài cửa sổ đo cảnh báo giả đầu tiên. FP (false positive, cảnh báo giả) là alert sinh ra khi không có tấn công.
  >
  > Cửa sổ chạy từ 20:40:10 ngày 18/10 đến 11:01:59 ngày 18/11/2026, giờ Việt Nam. Mốc đầu dời từ 18:40 sang 20:40 vì đĩa VPS đầy hôm 18/10. Mốc cuối chốt ngay trước Recall lần 2. Trong cửa sổ chỉ có log nền lành tính. Kết quả trong `fp-window.txt`: 0 alert tương quan.
  >
  > Mẹo nhớ: 734 chia 24 ra 30,6.

- [ ] **77 giờ**; **101,5 giờ** *(Hai lần đo FP sau khi sửa. Nguồn: `fp-window-2.txt`, `fp-window-3.txt`)*

  **Giải thích:**
  > Đây là hai lần đo FP trực tiếp sau khi sửa lỗi:
  > - 77 giờ: từ 03:00 ngày 23/11 đến 08:00 ngày 26/11/2026, trên log nền đã đúng giờ (sau khi cài tzdata ngày 22/11). Kết quả `fp-window-2.txt`: 0 alert tương quan.
  > - 101,5 giờ: từ 11:30 ngày 26/11 đến 17:00 ngày 30/11/2026, gồm trọn hai ngày cuối tuần. Kết quả `fp-window-3.txt`: 0. Riêng 48 giờ cuối tuần (`fp-window-3-cuoituan.txt`) cũng 0.
  >
  > Lưu ý: log nền không có hoạt động cuối tuần, nên số 0 của hai ngày đó ít ý nghĩa.

- [ ] **FP = 0** *(Ở cả bốn lần đo. Nguồn: như trên và `fp-replay-2026-11-22.txt`)*

  **Giải thích:**
  > FP = 0 nghĩa là lớp tương quan không sinh alert nào khi không có tấn công. Kết quả lặp lại ở bốn lần đo:
  > - cửa sổ 734,36 giờ (`fp-window.txt`);
  > - phát lại bộ luật đã sửa trên cùng cửa sổ bằng `replay_fp.py` (`fp-replay-2026-11-22.txt`);
  > - 77 giờ (`fp-window-2.txt`);
  > - 101,5 giờ (`fp-window-3.txt`).
  >
  > Khi trả lời, luôn nói kèm điều kiện: log nền do app-logger của chính đồ án sinh, chưa phải lưu lượng doanh nghiệp thật (mục 4.9). Số 0 chỉ cho thấy luật không tự kêu trên nền đó.

- [ ] **3/6, 6/6, 6/6, 7/7, 7/7** *(Năm lần đo Recall. Nguồn: `recall-*.txt`, `demo-2026-11-26.txt`)*

  **Giải thích:**
  > Recall là tỉ lệ tấn công bắt được trên tổng số tấn công. Năm lần đo:
  > - 3/6 (18/10, Chủ nhật): trượt 3 luật vì đăng nhập ngoài giờ mang `100123`, còn luật tương quan lúc đó chỉ nhận `100110`.
  > - 6/6 (18/11, giờ hành chính).
  > - 6/6 (20/11, ngoài giờ, sau khi sửa bộ lọc).
  > - 7/7 (22/11, Chủ nhật, qua agent erp01, thêm kịch bản priv-config).
  > - 7/7 (26/11, giờ hành chính, demo tự động).
  >
  > Nguồn lần lượt: `recall-day0.txt`, `recall-day20.txt`, `recall-ngoaigio-2026-11-20.txt`, `recall-via-agent-2026-11-22.txt`, `demo-2026-11-26.txt`. Bảng 4.2 mới có bốn lần đầu.

- [ ] **52 – 54 giây** *(MTTD, một lần đo. Nguồn: mục 4.3)*

  **Giải thích:**
  > MTTD (độ trễ phát hiện) là thời gian từ sự kiện cuối của kịch bản tới lúc correlator ghi dòng log `Rule '…': N finding`.
  >
  > Đồ án đo một lần trên kịch bản full ngày 20/11/2026. 17 sự kiện gửi từ 10:41:39 đến 10:41:43. Finding được ghi lúc 10:42:34,8 đến 10:42:35,1. Vậy độ trễ là 52 đến 54 giây, nằm trong một chu kỳ quét 60 giây.
  >
  > Không đo bằng `@timestamp` của alert tương quan vì trường này trôi theo mỗi lần quét. Chỉ có một lần đo nên không nêu được trung bình.

- [ ] **8/8 rồi 9/9**; **18/18**; **12/14** *(Unit test, kiểm thử âm tính, test_rules. Nguồn: `unit-test-*`, `negative-rule-test-*`, `test-rules-*`)*

  **Giải thích:**
  > Đây là kết quả ba bộ kiểm thử:
  > - Unit test (kiểm thử từng hàm của engine bằng dữ liệu giả, không cần Indexer): 8/8 ngày 20/11, rồi 9/9 sau khi thêm test kiểm tra bộ lọc đăng nhập ngoài giờ (`unit-test-2026-11-20.txt`, `unit-test-2026-11-20b.txt`).
  > - Kiểm thử âm tính (dòng log không được khớp nhầm luật): 18/18 ngày 20/11. Ngày 22/11 lúc đầu 17/18 vì chính bài test phụ thuộc giờ; sửa test xong đạt 18/18.
  > - `test_rules.sh`: 12/14 dòng ra đúng kỳ vọng ghi trong comment. Hai dòng NOTOK, FAILED_OK ra `100103`, đúng thiết kế nhưng comment ghi sai.

- [ ] **44 thành 7** (22 alert mức ≥ 10) *(Giá trị của lớp 3. Nguồn: Bảng 4.4)*

  **Giải thích:**
  > Bảng 4.4 so sánh hai lớp trên cùng luồng sự kiện của 5 kịch bản. Lớp 1 và 2 (ruleset Wazuh và luật tự viết) sinh 44 alert, trong đó 22 alert mức từ 10 trở lên. Lớp 3 (engine tương quan) gom lại thành 7 alert, mỗi alert gắn một đối tượng và mã MITRE ATT&CK.
  >
  > Con số đo giá trị của lớp 3: người trực đọc ít dòng hơn và thấy được chuỗi. Với kịch bản impossible-travel, lớp 1 và 2 chỉ có 4 alert mức 3. Nguồn là lần Recall 18/11; riêng hàng full lấy từ demo 20/11.
  >
  > Mẹo nhớ: 44, 22, 7.

- [ ] **147 alert/ngày** (ngày làm việc khoảng 207, cuối tuần khoảng 12) *(Tải lớp 1–2 trong 30,6 ngày. Nguồn: mục 4.7)*

  **Giải thích:**
  > Đây là tải của lớp 1 và 2 khi không có tấn công, trong đợt đo 30,6 ngày (mục 4.7). Trung bình 147 alert mỗi ngày; ngày làm việc khoảng 207, cuối tuần khoảng 12. Không alert nào mức từ 10 trở lên.
  >
  > Số 147 khớp dòng `Alert/ngay: TB 147` trong `health-summary.txt`. Số 207 và 12 tính từ kích thước index từng ngày (mục 4.6). Đây là cơ sở cho nhịp vận hành: hằng ngày chỉ xem alert lớp 3 và alert critical/high. Lưu ý: log nền đợt này lệch giờ, nên mỗi ngày làm việc có 64 đến 110 alert `100122` lẽ ra là `100110`.

- [ ] **178 / 192 / 225** *(Alert/ngày sau khi sửa giờ, 23 – 25/11. Nguồn: `baseline-2.txt`)*

  **Giải thích:**
  > Đây là số alert lớp 1 và 2 mỗi ngày sau khi sửa lỗi giờ của endpoint (cài tzdata ngày 22/11). Ba ngày làm việc 23, 24, 25/11/2026 lần lượt có 178, 192, 225 alert; ngày 23/11 tính từ 03:00.
  >
  > Trong đó 138 đến 178 alert là đăng nhập bình thường `100110`. Có 0 alert `100122` và 0 alert mức từ 10 trở lên. Nguồn: `baseline-2.txt`.
  >
  > Nên so ba số này với mức khoảng 207 của ngày làm việc trong đợt trước, vì đây đều là ngày làm việc.

- [ ] **398 KB/ngày**; **35 MB / 90 ngày** (ngoại suy) *(Dung lượng. Nguồn: mục 4.6)*

  **Giải thích:**
  > 398 KB/ngày là dung lượng index trung bình mỗi ngày trong 30 ngày (18/10 đến 17/11), tính từ kích thước index thật (mục 4.6). Ngày làm việc khoảng 506 KB, ngày cuối tuần khoảng 100 KB.
  >
  > 35 MB cho 90 ngày với 3 endpoint là ngoại suy tuyến tính, tức nhân số trung bình lên, chưa phải số đo. Báo cáo cũng ngoại suy khoảng 0,6 GB cho 50 endpoint. Khi trả lời, nói rõ chữ “ngoại suy” và nói rằng chưa tính FIM realtime, SCA, syscollector trên máy thật.

- [ ] RAM **khoảng 2,7 GB / 7,9 GB**; heap tối đa **79%**; đĩa **44% lên 55%** *(Tài nguyên. Nguồn: `health.log` (bảng tóm tắt không có các số này))*

  **Giải thích:**
  > Đây là mức dùng tài nguyên trong đợt theo dõi sức khoẻ, đọc từ `health.log` (30 phút một dòng) và Hình 4.3.
  > - RAM: khoảng 2,6 đến 3,1 GB trên tổng 7,9 GB; mục 4.6 làm tròn là khoảng 2,7 GB.
  > - Heap (vùng nhớ của Java) của Indexer: cao nhất 79%, dưới ngưỡng cần xử lý 85%.
  > - Đĩa: từ 44% (sau khi dọn sự cố đầy đĩa ngày 18/10) lên 55%.
  >
  > Lưu ý: `health-summary.txt` không in các số RAM, heap, đĩa. Muốn chỉ nguồn, hãy chỉ `health.log`.

- [ ] **30,8 ngày**, 0 lần khởi động lại, sẵn sàng 100% *(Độ ổn định trong đợt theo dõi sức khoẻ. Nguồn: `health.log`)*

  **Giải thích:**
  > 30,8 ngày là khoảng theo dõi sức khoẻ trong `health-summary.txt`. Nó chạy từ điểm đo đầu lúc 17:14 ngày 18/10 (lúc bật cron) đến 12:30 ngày 18/11/2026, giờ Việt Nam. Script `health_snapshot.sh` ghi một dòng vào `health.log` mỗi 30 phút.
  >
  > Kết quả: không mất điểm đo nào quá 45 phút, 0 lần container khởi động lại, độ sẵn sàng 100%. Tệp in 100,07% vì có 1.480 điểm so với 1.479 kỳ vọng (xem điểm t10-2). Lần duy nhất số agent giảm dưới 3 là sự cố đầy đĩa ngày 18/10, trước cửa sổ đo FP.

- [ ] **135 alert** *(Tấn công SSH thật vào fs01. Nguồn: `demo-2026-11-26.txt`)*

  **Giải thích:**
  > 135 là số alert lớp 1 và 2 trên fs01 khi container attacker tấn công SSH thật vào fs01: dò quét, dò mật khẩu, đăng nhập, sudo lên root, sửa tệp cấu hình. Các alert đến từ luật có sẵn của Wazuh như `5710`, `5503`, `5760`, `40112`, `5402`, `550`.
  >
  > Con số lặp lại ở hai lần chạy: 22/11 (mục 4.2) và demo 26/11 (`demo-2026-11-26.txt`). Lớp 3 sinh thêm `brute_force_then_success` cho IP 172.19.0.9 và `privilege_then_config_change` cho fs01. Phần tấn công SSH này nằm ngoài các kịch bản tính Recall.

- [ ] Phân biệt **30,6 ngày** và **30,8 ngày** *(30,6 ngày là cửa sổ đo FP; 30,8 ngày là khoảng theo dõi sức khoẻ. Hai số đều đúng nhưng đo hai thứ khác nhau.)*

  **Giải thích:**
  > Hai số này đo hai thứ khác nhau:
  > - 30,6 ngày (734,36 giờ) là cửa sổ đo FP: 20:40:10 ngày 18/10 đến 11:01:59 ngày 18/11/2026. Mốc đầu tính sau sự cố đầy đĩa.
  > - 30,8 ngày là khoảng theo dõi sức khoẻ: 17:14 ngày 18/10 đến 12:30 ngày 18/11/2026. Mốc đầu là lúc bật cron `health_snapshot.sh`.
  >
  > Cả hai đều theo giờ Việt Nam. Khoảng sức khoẻ bắt đầu sớm hơn và kết thúc muộn hơn, nên dài hơn.
  >
  > Mẹo nhớ: FP là 6, sức khoẻ là 8.


---

## Tầng 11. Điểm dễ bị hỏi vặn

*Tích khi đã chuẩn bị được câu trả lời, hoặc đã sửa trong báo cáo.*

Tầng này liệt kê những chỗ trong đồ án còn vênh, còn yếu hoặc dễ bị hỏi vặn. Một số chỗ là lỗi trình bày trong báo cáo, sửa được trước khi nộp. Một số là giới hạn thật của hệ thống, chỉ có thể thừa nhận và nêu hướng sửa.

Với mỗi điểm, phần giải thích nói rõ vấn đề là gì, vì sao hội đồng có thể hỏi, và gợi ý một câu trả lời ngắn, trung thực. Nguyên tắc chung: tự nói ra điểm yếu trước khi bị hỏi, dẫn đúng mục báo cáo và tệp kết quả, không hứa điều chưa làm.

Đọc xong, bạn phải trả lời được từng điểm trong khoảng nửa phút mà không né.

**Đọc gì:**

- `docs/bao-ve-hoi-dong.md`, `docs/kich-ban-hoi-dong.md`: bộ câu hỏi và kịch bản demo có sẵn, viết ngày 18/10 nên vài chỗ đã cũ; lấy báo cáo làm chuẩn

### Chỗ còn vênh hoặc yếu

- [ ] Bảng 4.2 mới có 4 cột Recall; lần 5 (26/11) chỉ có trong phần chữ.

  **Giải thích:**
  > **Vấn đề.** Bảng 4.2 có tiêu đề “bốn lần đo” và chỉ có cột cho lần 1 đến lần 4. Lần 5 là demo tự động lúc 09:00 ngày 26/11/2026, trong giờ hành chính, qua agent erp01, đạt 7/7. Lần này chỉ được kể trong phần chữ của mục 4.3 và phần Kết luận.
  >
  > **Vì sao bị hỏi.** Phần chữ nói năm lần, bảng có bốn cột. Người đọc kỹ sẽ hỏi lần 5 ở đâu, hoặc nghi số liệu được thêm vào sau.
  >
  > **Cách xử lý.** Thêm cột “Lần 5 (26/11, giờ HC, qua erp01)” với các giá trị 1/1, 2/2, 1/1, 1/1, 1/1, 1/1, tổng 7/7, và đổi tiêu đề thành “năm lần đo”. Số lấy từ `demo-2026-11-26.txt`.
  >
  > **Gợi ý trả lời.** “Lần 5 là lần chạy lại tự động trong giờ hành chính để kiểm chứng lần 4. Em đã ghi ở mục 4.3, bảng chưa cập nhật. Tệp gốc là `demo-2026-11-26.txt`.” Nếu được hỏi về các dòng `[?]` trong tệp đó: đó là finding còn lại của kịch bản trước trong cùng cửa sổ luật, không tính vào TP hay FN.

- [ ] "1.480/1.479 điểm đo" ở mục 4.6: điểm thừa là lần chạy tay lúc bật cron (17:14 ngày 18/10), lệch lưới 30 phút; công thức số kỳ vọng làm tròn xuống nên không tính nó. Đo không thiếu điểm nào. **Đã sửa câu trong báo cáo ngày 01/12.**

  **Giải thích:**
  > **Vấn đề.** Mục 4.6 ghi “1.480/1.479 điểm đo”. Đọc nhanh thì giống như đo được nhiều hơn mức tối đa có thể. `health-summary.txt` còn in độ sẵn sàng 100,07%.
  >
  > **Nguyên nhân** (đã kiểm tra trong `health.log` và `scripts/plot_health.py`):
  > - Số kỳ vọng tính bằng `int(span // 1800) + 1`. `span` là thời gian từ điểm đầu đến điểm cuối; 1800 giây là chu kỳ cron 30 phút.
  > - Điểm đầu tiên lúc 10:14:39 UTC ngày 18/10 (17:14 giờ Việt Nam) là lần chạy tay khi bật cron ở bước H1 (Bảng 3.6). Nó lệch khỏi lưới phút :00 và :30 của cron. Điểm thứ hai lúc 10:30:02, chỉ cách 15 phút.
  > - Từ 10:30 ngày 18/10 đến 05:30 ngày 18/11 (UTC) có đủ 1.479 điểm cron, không trùng, không thiếu. Cộng điểm chạy tay ra 1.480.
  > - Phép chia lấy phần nguyên bỏ mất khoảng lẻ 15 phút đầu, nên kỳ vọng chỉ là 1.479.
  >
  > **Vì sao bị hỏi.** Tỉ lệ vượt 100% làm người đọc nghi cách tính.
  >
  > **Gợi ý trả lời.** “Điểm thừa là lần chụp tay lúc bật cron 17:14 ngày 18/10, lệch lưới 30 phút. Công thức kỳ vọng làm tròn xuống nên không tính nó. 1.479 điểm cron đều đủ.” Nên sửa câu trong báo cáo cho rõ như vậy.
  >
  > **Trạng thái.** Ngày 01/12/2026 câu trong mục 4.6 đã được viết lại: ghi 1.480 điểm đo so với 1.479 điểm kỳ vọng, nêu rõ điểm dư là lần chạy tay khi bật cron.

- [ ] Syslog 514 trên VPS chỉ bind 127.0.0.1, trong khi thiết kế (2.3.2) nói nhận syslog từ LAN. Hướng trả lời: VPS không có thiết bị LAN thật; khi triển khai thật thì bind ra IP LAN và thu hẹp `allowed-ips`.

  **Giải thích:**
  > **Vấn đề.** Mục 2.3.2 thiết kế để router, firewall gửi syslog về cổng `514/udp` từ LAN; `allowed-ips` (danh sách dải IP được phép gửi) gồm ba dải mạng riêng. Trên VPS, lớp `docker-compose.vps.yml` bind `514/udp` vào 127.0.0.1 (Bảng 3.5, mục 2.9), nên chỉ chính VPS gửi vào được. Log firewall fw01 trong đợt đo là log mô phỏng, do `simulate_attack.py` gửi từ VPS tới 127.0.0.1:514.
  >
  > **Vì sao bị hỏi.** Thiết kế và triển khai không khớp nhau. Hội đồng có thể hỏi hệ thống nhận syslog từ thiết bị thật bằng cách nào.
  >
  > **Gợi ý trả lời.** “VPS không có thiết bị LAN thật, nên em bind 127.0.0.1 để không mở cổng UDP không xác thực ra Internet. Khi triển khai ở doanh nghiệp, máy chủ SIEM đặt trong LAN, cổng 514 bind ra IP LAN, và `allowed-ips` thu hẹp đúng dải LAN, như Kiến nghị số 2.” Có thể nói thêm: syslog UDP không xác thực và IP nguồn giả mạo được (mục 2.3.2), nên càng phải giới hạn chặt.

- [ ] Bảng 2.4 xếp dải 100900 trước dải 100300.

  **Giải thích:**
  > **Vấn đề.** Bảng 2.4 (quy ước dải ID luật tự viết) liệt kê theo thứ tự 100100, 100200, 100900, rồi mới đến 100300. Thứ tự tăng dần phải là 100100, 100200, 100300, 100900.
  >
  > **Vì sao bị hỏi.** Đây là lỗi trình bày nhỏ, nhưng người đọc kỹ dễ thấy và có thể hỏi dải 100300 có gì đặc biệt. Dải này dùng để tinh chỉnh luật có sẵn của Wazuh. Hiện có luật `100300` (level 0) bỏ qua cảnh báo rootcheck `510` giả trên `/bin/diff` và `/usr/bin/diff`.
  >
  > **Cách xử lý.** Đổi chỗ hai hàng trong bảng trước khi nộp.
  >
  > **Gợi ý trả lời** nếu bị hỏi trước khi sửa: “Thứ tự hàng trong bảng là lỗi trình bày của em. Về nội dung, bốn dải không chồng lên nhau, và `local_rules.xml` có đủ 25 luật trong bốn dải đó.”

- [ ] Mục 2.6.4 và 2.7 vẫn ghi "đến ngày 20/11/2026". Tầng xác minh thứ tự và ISM đến nay vẫn chưa làm.

  **Giải thích:**
  > **Vấn đề.** Mục 2.6.4 ghi “Đến ngày 20/11/2026 phương án này chưa được hiện thực”, nói về tầng xác minh thứ tự cho luật sequence. Mục 2.7 ghi “Đến ngày 20/11/2026, Indexer chưa có ISM policy nào”. ISM (Index State Management) là cơ chế của OpenSearch tự xoá hoặc chuyển index cũ theo chính sách. Báo cáo đã có số liệu tới 30/11 và sự việc ngày 01/12, nên mốc 20/11 trông như đã cũ.
  >
  > **Vì sao bị hỏi.** Hội đồng có thể hiểu là sau 20/11 đã làm xong, hoặc hỏi thẳng từ đó đến nay đã làm chưa.
  >
  > **Cách xử lý.** Đổi mốc thành ngày chốt báo cáo và giữ nguyên ý: hai việc này chưa làm. Mã `engine.py` hiện vẫn dùng điều kiện `first[i] <= last[i+1]`.
  >
  > **Gợi ý trả lời.** “Hai việc này em chưa làm. Tầng xác minh thứ tự đã có thiết kế ở mục 2.6.4. Với ISM, em mới đề xuất chính sách xoá index cũ hơn N ngày. Cả hai đều nằm trong bảng hạn chế.”

- [ ] Comment trong `test_rules.sh` ghi kỳ vọng 100101 cho NOTOK / FAILED_OK, trong khi kết quả đúng thiết kế là 100103.

  **Giải thích:**
  > **Vấn đề.** Trong `scripts/test_rules.sh`, comment phía trên hai dòng `result=NOTOK` và `result=FAILED_OK` ghi kỳ vọng `100101`. Kết quả thật ở cả hai lần chạy (20/11 và 22/11) là `100103`.
  >
  > `100103` (level 2) bắt dòng AUTH đã decode đúng nhưng không phải đăng nhập thành công hay thất bại. `100101` (level 1) dành cho dòng không decode được. Dòng NOTOK decode bình thường, chỉ có giá trị trạng thái lạ, nên `100103` mới đúng thiết kế ở mục 2.5.3.
  >
  > **Vì sao bị hỏi.** Nếu hội đồng mở script và thấy comment khác kết quả, họ có thể hỏi ca này đạt hay không đạt.
  >
  > **Gợi ý trả lời.** “Hai ca này kiểm tra rằng NOTOK không ra `100110` và FAILED_OK không ra `100111`. Điều đó đạt. Comment ghi `100101` là sai so với thiết kế hiện tại; Bảng 3.3 và mục 4.4 ghi theo kết quả thật. Em sẽ sửa comment.”

- [ ] Điều kiện sequence còn lỏng (2.6.4): đã tự nhận, chưa sửa. Phải giải thích được ví dụ từ 09:05 đến 09:50.

  **Giải thích:**
  > **Vấn đề.** Luật sequence (chuỗi nhiều giai đoạn có thứ tự) chỉ kiểm tra `first[i] <= last[i+1]`: giai đoạn trước bắt đầu trước khi giai đoạn sau kết thúc. Mỗi giai đoạn chỉ được tóm bằng mốc sớm nhất và muộn nhất, nên các sự kiện không bị buộc nằm trên cùng một dòng thời gian.
  >
  > **Ví dụ** (mục 2.6.4), luật `account_takeover_to_exfil`, cửa sổ 1 giờ, cùng một tài khoản:
  > - 09:05 đăng nhập; 09:10 và 09:20 xuất báo cáo; 09:30 gõ sai mật khẩu 3 lần; 09:50 đăng nhập lại.
  > - Giai đoạn sai mật khẩu có first = 09:30. Giai đoạn đăng nhập có first = 09:05, last = 09:50. Giai đoạn xuất có last = 09:20.
  > - Kiểm tra: 09:30 <= 09:50 đúng; 09:05 <= 09:20 đúng. Luật kích hoạt mức critical, dù sau lần đăng nhập 09:50 không có lần xuất nào.
  >
  > Ví dụ này rút từ phân tích mã nguồn, chưa dựng thực nghiệm.
  >
  > **Vì sao bị hỏi.** Đây là cảnh báo critical giả trong tình huống đời thường.
  >
  > **Gợi ý trả lời.** “Em chọn điều kiện lỏng để không bỏ sót trường hợp dò mật khẩu vẫn tiếp diễn sau khi kẻ tấn công đã vào được. Cái giá là ví dụ 09:05 đến 09:50. Cách sửa đã thiết kế là tầng xác minh thứ hai, đi lần lượt qua sự kiện thật của từng khoá ứng viên. Em chưa hiện thực.”

- [ ] Kiểm chứng vòng tròn: luôn tự nói trước rằng Recall đo độ thông suốt của chuỗi xử lý, không đo năng lực bắt tấn công thật.

  **Giải thích:**
  > **Vấn đề.** Recall được đo trên bộ kịch bản do chính đồ án viết (`simulate_attack.py`), và luật cũng do đồ án viết. Người ra đề và người làm bài là một, nên đạt 7/7 là điều dễ hiểu. Hiện tượng này gọi là kiểm chứng vòng tròn (mục 4.9).
  >
  > **Vì sao bị hỏi.** Đây là câu phản biện quen thuộc với mọi đồ án tự viết luật rồi tự đo. Nếu để hội đồng nói ra trước, bạn sẽ ở thế phòng thủ.
  >
  > **Gợi ý trả lời**, nên tự nói trước: “Recall ở đây đo độ thông suốt của chuỗi xử lý: log đi qua decoder, luật, Indexer, correlator và ra đúng alert. Nó không đo năng lực bắt tấn công thật. Phần gần thực tế nhất là tấn công SSH thật từ container attacker vào fs01, sinh 135 alert và kích hoạt `brute_force_then_success`, `privilege_then_config_change`; phần đó cũng do em dựng.”
  >
  > Có thể nói thêm: chính quá trình đo đã tìm ra một khoảng trống thật của bộ luật (3/6 ngày Chủ nhật), nên phép đo vẫn có ích để kiểm tra.

- [ ] "Đã khảo sát doanh nghiệp chưa?": chưa; dùng mô hình doanh nghiệp mẫu để lặp lại được phép thử.

  **Giải thích:**
  > **Vấn đề.** Đồ án không khảo sát doanh nghiệp cụ thể nào. Mục 1.8 nói rõ: đồ án dựng một mô hình doanh nghiệp mẫu trong lab (erp01, fs01, pc01, fw01, attacker) đại diện cho một SMB điển hình. Ứng dụng ERP và log nền cũng là mô phỏng.
  >
  > **Vì sao bị hỏi.** Hội đồng muốn biết bài toán có xuất phát từ nhu cầu thật không, và kết quả có áp dụng được không.
  >
  > **Gợi ý trả lời.** “Chưa ạ. Em dùng mô hình doanh nghiệp mẫu để mọi phép thử lặp lại được, ví dụ đo lại Recall trong cùng điều kiện sau khi sửa luật. Rủi ro ưu tiên rút từ đặc thù SMB ở mục 1.7 và 1.10. Trước khi áp dụng thật, cần chạy hai tuần ở chế độ quan sát để hiệu chỉnh ngưỡng, như Kiến nghị số 5.”
  >
  > Đừng nói là đã khảo sát. Mục 4 phần Mở đầu có cụm “khảo sát bài toán”; bạn nên chuẩn bị giải thích cụm này cho khớp với mục 1.8.

- [ ] "Active response có chặn thật không?": có, nhưng chỉ trong network namespace của container; agent khởi động lại thì mất lệnh chặn; khi áp dụng thật phải đẩy lên firewall biên.

  **Giải thích:**
  > **Vấn đề.** Active response (phản ứng tự động) dùng lệnh `firewall-drop` chặn IP 600 giây khi `100120` hoặc `100220` kích hoạt. Trước 22/11/2026, lệnh chạy nhưng không chặn được vì container thiếu iptables. Alert `651` vẫn hiện, nên dễ tưởng là đã chặn.
  >
  > Sau bản sửa 22/11, chặn được thật: attacker 172.19.0.9 không mở được cổng 22 của erp01 nhưng vẫn vào được fs01, và lệnh chặn tự gỡ sau 600 giây (`active-response-2026-11-22.txt`, demo 26/11).
  >
  > **Giới hạn.** Lệnh chặn nằm trong network namespace (không gian mạng riêng) của từng container, không đụng firewall của VPS. Khi agent khởi động lại, Wazuh gỡ hết lệnh chặn; lần thử đầu IP bị gỡ sau khoảng 2 phút.
  >
  > **Vì sao bị hỏi.** Hội đồng muốn biết “tự động chặn” là thật hay chỉ là cấu hình.
  >
  > **Gợi ý trả lời.** “Có, em đã kiểm chứng bằng bảng iptables và thử kết nối. Nhưng lệnh chỉ chặn trong container. Khi áp dụng thật, phải đẩy lệnh chặn lên firewall biên hoặc agent trên máy chủ thật, như Kiến nghị số 8.”

- [ ] "Vì sao không dùng Sigma hay rule có sẵn của OpenSearch?": báo cáo không bàn tới. Chuẩn bị một câu trả lời ngắn dựa trên mục 2.1 (YAML tự định nghĩa vừa đủ cho 3 kiểu luật, ít phụ thuộc, giải thích được từng dòng).

  **Giải thích:**
  > **Vấn đề.** Sigma là một định dạng luật phát hiện dùng chung, viết bằng YAML, chuyển được sang truy vấn của nhiều SIEM. OpenSearch cũng có plugin Security Analytics dùng luật Sigma. Hai thông tin này là kiến thức chung (chưa kiểm chứng trong dự án), kể cả việc Wazuh Indexer 4.9.2 có kèm plugin đó hay không. Báo cáo không bàn tới hai lựa chọn này.
  >
  > **Vì sao bị hỏi.** Hội đồng có thể hỏi vì sao phải tự viết engine khi đã có định dạng chuẩn.
  >
  > **Gợi ý trả lời**, dựa trên mục 2.1 và 2.6.2: “Em chưa đánh giá Sigma, đây là thiếu sót. Em chọn YAML tự định nghĩa vì ba kiểu luật threshold, distinct, sequence đã đủ cho bảy kịch bản. Engine chỉ phụ thuộc `requests` và PyYAML, 671 dòng, em giải thích được từng dòng. Luật của em ghép theo `rule.id` của các luật Wazuh tự viết cho log ERP riêng, nên kho luật có sẵn khó dùng trực tiếp. Hướng tiếp theo là thử viết lại bảy luật bằng Sigma để so sánh.”

- [ ] Mật khẩu mặc định của `kibanaserver` và `wazuh-wui`: đến 01/12/2026 vẫn dùng và attacker gọi được API quản trị qua mạng Docker; đã đổi cùng ngày, mục 2.9 đã ghi lại. Phải kể được: phát hiện thế nào, vì sao bind 127.0.0.1 không đủ, sửa ra sao.

  **Giải thích:**
  > **Vấn đề.** Đến ngày 01/12/2026, hai tài khoản dịch vụ vẫn dùng mật khẩu mặc định: `kibanaserver` (dashboard dùng để truy cập Indexer) và `wazuh-wui` (dashboard dùng để gọi Wazuh API, vai trò administrator). Bước D lúc triển khai chỉ đổi mật khẩu `admin` của Indexer.
  >
  > **Phát hiện thế nào.** Kiểm tra ngày 01/12/2026 cho thấy từ container attacker đăng nhập được Wazuh API và Indexer bằng mật khẩu mặc định của hai tài khoản này (mục 2.9).
  >
  > **Vì sao bind 127.0.0.1 không đủ.** Bind 127.0.0.1 chỉ giới hạn các cổng mà VPS mở ra ngoài. Attacker nằm cùng mạng Docker với manager và indexer, nên gọi thẳng tới các dịch vụ đó qua mạng nội bộ của Docker, không đi qua cổng của VPS.
  >
  > **Sửa ra sao.** Đổi cả hai mật khẩu ngay trong ngày. Giai đoạn D của quy trình triển khai được bổ sung bước bắt buộc đổi hai tài khoản này, và bước kiểm tra cả ba tài khoản đều từ chối mật khẩu mặc định.
  >
  > **Gợi ý trả lời.** Kể đủ ba ý trên, nhận đây là lỗi cấu hình của chính mình, và nêu bài học: phải đổi mọi mật khẩu mặc định, kể cả tài khoản dịch vụ ít người để ý.

- [ ] Correlator và Filebeat dùng chung `admin` (`all_access`), correlator còn tắt kiểm chứng chỉ. Chuẩn bị trả lời "quyền tối thiểu là gì?".

  **Giải thích:**
  > **Vấn đề.** Theo `docker-compose.yml`, manager (trong đó có Filebeat, công cụ đẩy alert sang Indexer) và correlator cùng lấy tài khoản từ biến `INDEXER_USERNAME`, hiện là `admin` (theo `docs/bao-ve-hoi-dong.md`). Tài khoản này có vai trò `all_access`, tức toàn quyền trên Indexer. Correlator còn đặt `INDEXER_VERIFY_CERTS` là false, tức không kiểm tra chứng chỉ TLS, trong khi Filebeat xác minh ở chế độ `full` (mục 2.9).
  >
  > **Vì sao bị hỏi.** SIEM giữ toàn bộ dấu vết an ninh. Ai chiếm được tiến trình đang cầm `admin` thì xoá được bằng chứng.
  >
  > **Quyền tối thiểu** (least privilege) là chỉ cấp đúng quyền tiến trình cần. Correlator chỉ cần:
  > - đọc trên `wazuh-alerts-*`;
  > - ghi và tạo index trên `siem-correlated-*`;
  > - tạo index template và gọi kiểm tra kết nối (`GET /`).
  >
  > **Gợi ý trả lời.** “Correlator đang dùng `admin`, em đã ghi đây là hạn chế. Cách sửa là tạo vai trò chỉ đọc `wazuh-alerts-*`, chỉ ghi `siem-correlated-*`, mount root CA vào container và bật xác minh chứng chỉ, như Kiến nghị số 3.” Bảng quyền chi tiết nằm ở câu 10 trong `docs/bao-ve-hoi-dong.md`.

- [ ] Mục 2.6.7 và 4.9 từng ghi nhánh luật SSH "chưa kiểm chứng bằng log thật", trái với mục 4.2 (tấn công SSH thật 22/11 và 26/11 đã kích hoạt `brute_force_then_success`). **Đã sửa ngày 01/12:** nay chỉ nhánh Windows được ghi là chưa kiểm chứng.

  **Giải thích:**
  > **Vấn đề.** Báo cáo tự mâu thuẫn ở một điểm. Mục 2.6.7 và mục 4.9 viết rằng các nhánh luật dùng ID luật SSH của Wazuh (5710, 5715, 40112…) "chưa được kiểm chứng bằng log thật". Hai câu này viết từ trước ngày 22/11. Sau đó mục 4.2 và Recall lần 5 ghi lại hai lần tấn công SSH thật từ container attacker vào fs01 (22/11 và 26/11): lớp 1–2 sinh 135 alert, có 40112, và `brute_force_then_success [172.19.0.9]` được kích hoạt.
  >
  > **Vì sao bị hỏi.** Thành viên hội đồng đọc kỹ sẽ thấy hai chỗ nói ngược nhau và hỏi "rốt cuộc đã kiểm chứng chưa".
  >
  > **Gợi ý trả lời.** "Nhánh SSH đã kiểm chứng bằng tấn công SSH thật ngày 22/11 và 26/11 (mục 4.2); câu ở mục 2.6.7 và 4.9 viết trước đó và cần sửa. Nhánh Windows (60106, 60122…) thì chưa kiểm chứng vì lab không có máy Windows." Tốt nhất là sửa hai câu đó trong báo cáo trước khi nộp.
  >
  > **Trạng thái.** Ngày 01/12/2026 đã sửa: mục 2.6.7 nay ghi nhánh SSH đã kiểm chứng bằng hai lần tấn công SSH thật, chỉ nhánh Windows chưa kiểm chứng; dòng tương ứng ở mục 4.9 cũng được sửa theo.

- [ ] Hình 2.3, YAML ở mục 2.6.2 và Phụ lục C từng chép bộ luật cũ trước 20/11 (bộ lọc đăng nhập thành công chỉ có 100110). **Đã sửa ngày 01/12:** cả ba chỗ nay có 100122, 100123; Phụ lục C khớp từng dòng với `smb_attack_chain.yml`.

  **Giải thích:**
  > **Vấn đề.** Ngày 20/11, bốn luật tương quan được sửa để coi cả 100122 và 100123 (đăng nhập ngoài giờ) là "đăng nhập thành công", không chỉ 100110. Tệp thật `correlation/rules/smb_attack_chain.yml` đã có bản sửa. Nhưng ba chỗ trong báo cáo vẫn chép bộ luật cũ: Hình 2.3, đoạn YAML ví dụ ở mục 2.6.2 và toàn văn Phụ lục C. Ở đó bộ lọc đăng nhập thành công chỉ có `100110`.
  >
  > **Vì sao bị hỏi.** Hội đồng có thể đối chiếu Phụ lục C với phần kể lỗi ở mục 2.6.7 và 4.3, rồi hỏi "luật trong phụ lục là bản trước hay sau khi sửa". Phụ lục cũ cũng làm người đọc tưởng lỗi chưa được sửa.
  >
  > **Gợi ý trả lời.** "Phụ lục C và Hình 2.3 chép bản trước 20/11; bản đang chạy trong repo đã có 100122, 100123 ở cả bốn luật, có unit test `test_dang_nhap_thanh_cong_gom_ca_ngoai_gio` bảo vệ." Nên thay Phụ lục C bằng nội dung tệp hiện tại trước khi nộp.
  >
  > **Trạng thái.** Ngày 01/12/2026 đã sửa: YAML ở mục 2.6.2, ô "Giai đoạn 2" của Hình 2.3 và bốn dòng trong Phụ lục C nay có 100122, 100123. Phụ lục C đã được so từng dòng với tệp thật và khớp.

- [ ] Bảng 4.1 và phần Kết luận từng nói chế độ `all` chạy cả 8 kịch bản. **Đã sửa ngày 01/12:** `all` ghép 5 kịch bản (71 sự kiện), bộ công cụ có 9 kịch bản tính cả `priv-config`.

  **Giải thích:**
  > **Vấn đề.** Bảng 4.1 ghi chế độ `all` là "chạy lần lượt tất cả kịch bản (71 sự kiện)"; phần Kết luận còn viết "chế độ all chạy lần lượt cả 8". Trong `scripts/simulate_attack.py`, hàm `scenario_all` chỉ ghép 5 kịch bản: scan-then-login, full, spray, impossible-travel, insider. Ba kịch bản đơn còn lại vẫn có mặt gián tiếp: bruteforce nằm trong full, portscan nằm trong scan-then-login, việc xuất dữ liệu của exfil có trong full và insider. Kịch bản `priv-config` (thêm ngày 22/11) không có trong `all`.
  >
  > **Vì sao bị hỏi.** Con số 71 sự kiện và chữ "cả 8" không khớp nhau nếu ai đó đọc mã.
  >
  > **Gợi ý trả lời.** "`all` ghép 5 kịch bản và đã bao trùm hành vi của 3 kịch bản đơn còn lại, tổng 71 sự kiện; `priv-config` chạy riêng vì cần đi qua agent erp01." Có thể sửa câu trong Kết luận cho chính xác.
  >
  > **Trạng thái.** Ngày 01/12/2026 đã sửa: dòng `all` của Bảng 4.1 ghi rõ 5 kịch bản được ghép; phần Kết luận ghi 9 kịch bản (8 ở Bảng 4.1 và `priv-config`) cùng chế độ `all`.


---

## Tầng 12. Tự tay chạy

*Chạy trên VPS với quyền root, trong thư mục SIEM-raw. Tích khi đã chạy và hiểu kết quả.*

Tầng này là tám bước bạn tự gõ lệnh trên VPS, với quyền root, trong thư mục SIEM-raw. Mục đích là tự thấy hệ thống chạy, thay vì chỉ đọc kết quả có sẵn.

Thứ tự đi từ ngoài vào trong: container, agent, một dòng log qua decoder và luật, hai bộ kiểm thử luật, correlator, một kịch bản tấn công, rồi unit test của engine. Bước 7 sinh alert thật vào Indexer, nên chỉ chạy khi không có đợt đo cảnh báo giả nào đang mở.

Với mỗi lệnh, phần giải thích nói từng phần lệnh làm gì, kết quả đúng trông thế nào, và ra khác thì nghĩa là gì. Làm xong, bạn phải tự chạy lại được trước hội đồng và tự đọc được kết quả.

### Tám bước

- [ ] Xem các container đang chạy.

  ```bash
  docker ps --format '{{.Names}}\t{{.Status}}'
  ```

  **Giải thích:**
  > Lệnh này liệt kê các container đang chạy.
  > - `docker ps`: danh sách container đang chạy. Container đã dừng không hiện; thêm `-a` để xem cả chúng.
  > - `--format '{{.Names}}\t{{.Status}}'`: chỉ in hai cột là tên và trạng thái, cách nhau bằng tab.
  >
  > **Kết quả đúng:** 8 dòng. Bốn container của stack là `siem-raw-wazuh.manager-1`, `siem-raw-wazuh.indexer-1`, `siem-raw-wazuh.dashboard-1`, `siem-raw-correlator-1`. Bốn máy lab là `erp01`, `fs01`, `pc01`, `attacker`. Cột trạng thái đều bắt đầu bằng `Up`, kèm thời gian đã chạy.
  >
  > Nếu thiếu dòng nào, container đó đã dừng. Nếu thấy `Restarting`, container đang khởi động lại liên tục; với Indexer, nguyên nhân hay gặp là `vm.max_map_count` quá thấp (mục 3.2).

- [ ] Xem 4 agent và trạng thái Active.

  ```bash
  docker exec siem-raw-wazuh.manager-1 /var/ossec/bin/agent_control -l
  ```

  **Giải thích:**
  > Lệnh này hỏi manager danh sách agent.
  > - `docker exec siem-raw-wazuh.manager-1`: chạy một lệnh bên trong container manager.
  > - `/var/ossec/bin/agent_control -l`: công cụ quản lý agent của Wazuh; `-l` là liệt kê.
  >
  > **Kết quả đúng:** 4 dòng. Dòng ID 000 là chính manager, trạng thái `Active/Local`. Ba dòng còn lại là `erp01`, `fs01`, `pc01`, trạng thái `Active`. Vì vậy demo đếm “4 agent Active”, còn `health_snapshot.sh` chỉ đếm dòng kết thúc bằng `, Active` nên ghi `agents_active=3`. Attacker không cài agent nên không có trong danh sách.
  >
  > Nếu một máy hiện `Disconnected` hoặc `Never connected`, agent đó mất kết nối hoặc chưa đăng ký được. Xem `ossec.log` của máy đó theo `docs/runbook-deploy.md`.

- [ ] Đưa một dòng log qua decoder và rule, nhìn ba giai đoạn hiện ra như mục 1.5.2. Thử đổi `FAILED` thành `OK` hoặc `NOTOK`, đổi định dạng dòng, rồi xem ra luật nào.

  ```bash
  printf 'Nov 20 10:00:00 erp01 erpapp: AUTH result=FAILED user=nvhung srcip=192.168.10.24 reason=bad_password path=/api/login\n' | docker exec -i siem-raw-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
  ```

  **Giải thích:**
  > Lệnh này đưa một dòng log ERP qua bộ phân tích của Wazuh, không cần agent hay Indexer.
  > - `printf '...\n'`: in ra dòng log, kết thúc bằng xuống dòng.
  > - `|`: chuyển dòng đó làm đầu vào cho lệnh sau.
  > - `docker exec -i`: chạy lệnh trong container manager; `-i` giữ đầu vào mở để nhận dòng log.
  > - `wazuh-logtest`: bản tương tác của `wazuh-analysisd`.
  >
  > **Kết quả đúng** có ba phần như mục 1.5.2. `Phase 1` tách giờ, máy `erp01`, chương trình `erpapp`. `Phase 2` bóc `dstuser: 'nvhung'` và `srcip`. `Phase 3` ra `id: '100111'`, `level: '5'`, đăng nhập thất bại.
  >
  > Thử đổi:
  > - `OK`: ra `100110` trong giờ hành chính, `100122` ngoài giờ ngày thường, `100123` cuối tuần. Giờ xét theo đồng hồ lúc chạy, không theo giờ ghi trong dòng log.
  > - `NOTOK`: ra `100103`.
  > - Đổi thứ tự trường: ra `100101`, decoder con không bóc được.

- [ ] Chạy kiểm thử hồi quy của luật.

  ```bash
  bash scripts/test_rules.sh
  ```

  **Giải thích:**
  > Lệnh này chạy kiểm thử hồi quy cho decoder và luật. `bash scripts/test_rules.sh` đưa lần lượt 14 dòng log mẫu vào `wazuh-logtest` trong container manager. Mỗi dòng in một tiêu đề `==>` màu xanh, sau đó là các dòng decode và luật.
  >
  > Script không tự chấm đúng sai; bạn đối chiếu bằng mắt với comment trong script và Bảng 3.3. **Kết quả đúng** giống `test-rules-2026-11-20.txt`: `100111`, `100110` (ngoài giờ là `100122` hoặc `100123`), `100131`, `100141`, `100150`, `100200`, hai dòng `100103`, `100130`, `100130`, `100131`, rồi ba dòng `100101`. Hai dòng `100103` khác comment nhưng đúng thiết kế; vì thế báo cáo ghi 12/14.
  >
  > Nếu `rows=10000` ra `100130`, regex `pcre2` đã mất. Nếu không in gì, kiểm tra tên container, vì lỗi `docker exec` bị `|| true` che mất.

- [ ] Chạy kiểm thử âm tính.

  ```bash
  bash scripts/negative_rule_test.sh
  ```

  **Giải thích:**
  > Lệnh này chạy kiểm thử âm tính, tức kiểm tra các dòng log không được khớp nhầm luật. `bash scripts/negative_rule_test.sh` khai báo 18 ca thành dữ liệu. Mỗi ca là `must` (phải ra luật này) hoặc `must_not` (không được ra luật này), và script tự so sánh.
  >
  > **Kết quả đúng:** 4 nhóm (neo trạng thái đăng nhập, ngưỡng 10.000 dòng, dòng log hỏng, cấp quyền admin), mọi dòng là `PASS` màu xanh, cuối cùng in `18/18 ca dat`. Ca `AUTH result=OK` có thể ra `100110`, `100122` hoặc `100123` tuỳ giờ chạy; cả ba đều tính là đăng nhập thành công.
  >
  > Nếu có `FAIL` màu đỏ, một lỗi cũ đã quay lại, ví dụ mất neo `^OK$` hoặc mất `pcre2`. Script thoát với mã 1 khi có ca sai. Gõ `echo $?` ngay sau đó để xem mã thoát; 0 là đạt.

- [ ] Xem correlator đang quét; tìm các dòng "Vong quet xong".

  ```bash
  docker logs --tail 30 siem-raw-correlator-1
  ```

  **Giải thích:**
  > Lệnh này xem 30 dòng log cuối của correlator.
  > - `docker logs`: in những gì container ghi ra màn hình.
  > - `--tail 30`: chỉ lấy 30 dòng cuối.
  > - `siem-raw-correlator-1`: tên container correlator.
  >
  > **Kết quả đúng:** các dòng dạng `INFO    siem_correlator: Vong quet xong: 0 alert tuong quan, 0.1s`, cách nhau khoảng 60 giây. Khi không có tấn công, số alert bằng 0. Sau một kịch bản, xuất hiện thêm dòng `Rule '...': 1 finding` và số alert lớn hơn 0. Số này còn lớn hơn 0 trong nhiều vòng sau, tới khi sự kiện ra khỏi cửa sổ luật; mỗi vòng ghi đè cùng `_id` nên không sinh alert trùng.
  >
  > Nếu thấy `Cho Wazuh Indexer... (k/30)`, Indexer chưa sẵn sàng. Nếu thấy `loi khi chay`, truy vấn của một luật bị lỗi. Nếu dòng cuối cũ hơn vài phút, correlator đã treo hoặc dừng.

- [ ] Chạy một kịch bản, đợi khoảng 75 giây rồi xem log correlator và dashboard "SIEM-raw - Alert tương quan". *(Lệnh này sinh alert thật vào Indexer; đừng chạy trong lúc đang đo cảnh báo giả.)*

  ```bash
  python3 scripts/simulate_attack.py --scenario full
  ```

  **Giải thích:**
  > Lệnh này gửi kịch bản tấn công full vào manager.
  > - `python3 scripts/simulate_attack.py`: công cụ sinh sự kiện giả lập.
  > - `--scenario full`: dò mật khẩu 8 lần, đăng nhập được, tự cấp quyền admin, xuất dữ liệu, sửa giá.
  >
  > Mặc định script gửi syslog UDP tới 127.0.0.1:514, IP kẻ tấn công 203.0.113.77, tài khoản `nvhung`, cách nhau 1 giây. Màn hình in `Kich ban 'full': 17 su kien`, danh sách alert chờ đợi, từng sự kiện, rồi `Da gui 17 su kien`.
  >
  > **Kết quả đúng** sau khoảng 75 giây: log correlator có `Rule '...': 1 finding` cho `brute_force_then_success`, `account_takeover_to_exfil`, `mass_data_export_by_user`. Dashboard hiện 3 alert (2 critical, 1 high) trên `nvhung` và `203.0.113.77`, như Hình 3.3. Alert lớp 1 và 2 mang agent `wazuh.manager` vì đi qua syslog.
  >
  > Nếu không có alert lớp 1 và 2, kiểm tra đường syslog 514. Nếu có alert lớp 1 và 2 mà thiếu alert tương quan, xem log correlator.

- [ ] Chạy unit test của engine, rồi mở `data/results/demo-2026-11-26.txt` và `data/results/fp-window-3.txt` đối chiếu với số trong báo cáo.

  ```bash
  python3 correlation/tests/test_engine.py
  ```

  **Giải thích:**
  > Lệnh này chạy unit test của engine tương quan. `python3 correlation/tests/test_engine.py` chạy thẳng tệp test. Tệp dùng `FakeIndexer` (Indexer giả, trả kết quả dựng sẵn), nên không cần Indexer thật.
  >
  > **Kết quả đúng:** 9 dòng `[OK] ...` xếp theo tên hàm, ví dụ `[OK] nap 7 rule`, `[OK] doc_id tat dinh`, `[OK] 4 filter dang nhap thanh cong gom ca 100122/100123`, cuối cùng là `Tat ca test da qua.`. Tệp `unit-test-2026-11-20b.txt` là bản chạy bằng pytest, đạt 9/9.
  >
  > Nếu báo `No module named 'yaml'` hoặc `'requests'`, máy thiếu thư viện PyYAML hoặc requests. Nếu có `AssertionError`, dòng lỗi chỉ ra test nào hỏng.
  >
  > Sau đó mở `demo-2026-11-26.txt` (tìm `7/7` và `fs01 135`) và `fp-window-3.txt` (tìm `Tong alert tuong quan: 0` và `--hours 101.50`) để đối chiếu với mục 4.3 và 4.5.


---

## Từ điển nhanh

| Từ | Nghĩa ngắn |
|---|---|
| agent | chương trình nhỏ trên từng máy, gửi log về manager |
| decoder | bộ tách dòng log thành các trường có tên |
| rule / luật | điều kiện trên các trường; khớp thì sinh alert có ID và level |
| alert | bản ghi "có chuyện" do rule sinh ra, lưu trong Indexer |
| finding | kết quả một luật tương quan tìm được, được ghi thành alert lớp 3 |
| index | "bảng" dữ liệu trong OpenSearch, chia theo ngày |
| aggregation / bucket | phép gom nhóm và đếm trên Indexer / một nhóm kết quả |
| FIM / syscheck | giám sát thay đổi tệp |
| SCA | đánh giá cấu hình an toàn theo bộ tiêu chí |
| rootcheck | dò dấu hiệu rootkit, trojan |
| active response | Wazuh tự chạy lệnh (ở đây là chặn IP) khi luật được kích hoạt |
| white_list | các IP không bao giờ bị active response chặn |
| EDR | phần mềm trên từng máy ghi lại tiến trình, kết nối, thay đổi hệ thống |
| ISM | chính sách tự xoá index cũ của OpenSearch |
| HA | chịu lỗi nhiều node |
| SSH tunnel | đường hầm qua SSH để mở dashboard trên VPS mà không phơi cổng ra ngoài |
| log nền | hoạt động lành tính do app-logger sinh ra, dùng để đo cảnh báo giả |
| TP / FN / FP | bắt đúng / bỏ sót / báo nhầm |
| Recall / MTTD | tỉ lệ bắt được / thời gian từ sự kiện tới lúc phát hiện |
| tất định | cùng đầu vào thì luôn ra cùng kết quả (ở đây là `_id`) |

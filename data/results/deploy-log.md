| Thoi diem (gio VN) | Buoc | Ket qua / ghi chu |
|---|---|---|
| 2026-10-18T16:06:05+07:00 | B1 - commit trien khai | 5bd79f1 feat(deploy): add vps-deploy.sh staged deploy script |
| 2026-10-18T16:20:35+07:00 | D - doi mat khau admin | OK |
| 2026-10-18T16:40:54+07:00 | G5 - ket thuc kich ban tan cong cuoi | 2026-10-18T16:40:54+07:00 |
| 2026-10-18T16:40:54+07:00 | Bat dau cua so FP (G5 + 2 gio) | 2026-10-18T18:40:54+07:00 |
| 2026-10-18T17:14:40+07:00 | H1 - cron health_snapshot bat | */30 |
| 2026-10-18T20:19:30+07:00 | Tat Vulnerability Detector | Dia day 100% do vd_updater 19GB; tat de giai phong ~25GB (ngoai pham vi do rule tuong quan) |
| 2026-10-18T20:40:10+07:00 | Dat lai moc bat dau cua so FP | Moc cu 18:40 bi nhiem do dia day 100% (feed CVE); da tat VD, don dia ve 44%, he sach. Cua so FP tinh tu moc nay |
| 2026-11-18T11:01:59+07:00 | Ket thuc cua so FP | Chot truoc K3 (recall bom tan cong). Cua so 2026-10-18T20:40:10+07:00 -> 2026-11-18T11:01:59+07:00; tre so voi ke hoach 05-07/11 |
| 2026-11-18T11:09:58+07:00 | K3 - recall lan 2 | simulate_attack 2026-11-18T11:03:22+07:00 -> 2026-11-18T11:09:58+07:00 |
| 2026-11-18T11:10:04+07:00 | K - do lan 2 xong (K1-K4) | FP=0 / 734.36h; recall 6/6; file: fp-window.txt capacity-day20.txt recall-day20.txt report-day20.txt; chua keo ve laptop (K5) |
| 2026-11-20T10:45:21+07:00 | F2 - import dashboard SIEM-raw (bo sot luc trien khai) | Lan dau 422 (migrationVersion 7.10.0); sua build_dashboard.py (bo migrationVersion, bang dung schema bucket), import lai OK, dashboard hien du cot |
| 2026-11-20T17:40:11+07:00 | Sua bo loc 100122/100123 + do lai Recall ngoai gio | 4 luat them 100122/100123; unit test 9/9; recall ngoai gio 17:32-17:38 = 6/6 (8 alert 100122, 0 alert 100110); file recall-ngoaigio-2026-11-20.txt |
| 2026-11-22T20:45:51+07:00 | Sua mui gio endpoint | Image endpoint thieu tzdata -> dong ho UTC, app-logger lech 7 tieng tu dau dot do; them tzdata, build lai, tao lai erp01/pc01/fs01 (volume giu nguyen, 3 agent Active) |
| 2026-11-22T20:49:19+07:00 | Bat FIM realtime /etc/erpapp tren erp01 | Truoc do chi fs01 co; vps-deploy.sh da sua de bat ca erp01 |
| 2026-11-22T20:58:49+07:00 | Recall qua agent erp01 (Chu nhat) | --via-agent erp01, 7/7 (them priv-config); 7 alert 100123, 0 alert 100110; file recall-via-agent-2026-11-22.txt |
| 2026-11-23T03:00:00+07:00 | Mo cua so FP moi | Log nen dung gio + bo luat co 100122/100123. Doi tu 21:00 sang 00:00 23/11 vi 21:12-21:15 con chay tan cong SSH that; doi tiep sang 03:00 vi 23:42-23:56 thu active response. Cron 08:00 26/11 chay /home/analysis/fp-window-2.sh -> fp-window-2.txt, baseline-2.txt |
| 2026-11-22T21:05:00+07:00 | Gan MITRE cho luat tu viet | 100122/100123 T1078; 100141 T1078+T1098; 100150 T1565.001; nap lai manager, test_rules OK, negative 18/18 (sau khi sua test phu thuoc gio) |
| 2026-11-22T21:17:00+07:00 | Tinh chinh rootcheck 510 | Rule 100300 level 0 cho trojan gia /bin/diff, /usr/bin/diff (chuoi /dev/full); 3 lan quet sau do: 0 alert 510 |
| 2026-11-22T21:14:42+07:00 | Tan cong SSH that attacker -> fs01 | full-attack.sh + privesc.sh: 135 alert lop 1-2 (luat co san Wazuh), brute_force_then_success [172.19.0.9], privilege_then_config_change [fs01]; da don dau vet |
| 2026-11-22T21:16:16+07:00 | Phat lai bo luat moi tren cua so FP cu | replay_fp.py 734.36h: 0 finding (doi chieu truoc tren 4h ngay 20/11: khop 10/10 finding live) |
| 2026-11-22T23:56:00+07:00 | Sua active response | Endpoint them iptables + cap NET_ADMIN; 100120 location local, 100220 location all (truoc chay vo ich trong manager); white_list IP ha tang; sinh lai ossec.vps.conf (manager doc file nay). Kiem chung: erp01 chan 172.19.0.9 that, 100220 chan tren ca 3 endpoint, tu go sau 600s; file active-response-2026-11-22.txt |
| 2026-11-24T19:43:00+07:00 | Len lich demo tan cong tu dong | Cron root 09:00 26/11 chay scripts/demo_tan_cong.sh --sau-fp fp-window-2.txt (doi do FP xong, toi da 2 gio, khong xong thi huy): recall qua erp01, SSH that -> fs01, active response erp01; ket qua data/results/demo-2026-11-26.txt, log /home/analysis/demo-cron.log |
| 2026-11-26T09:13:24+07:00 | Do FP lan 2 + demo tu dong | FP: 0 alert tuong quan / 77.00h (23/11 03:00 -> 26/11 08:00), 0 alert muc>=10, 0 alert 100122. Demo 09:00-09:13: recall qua erp01 7/7, SSH that -> fs01 (brute_force_then_success [172.19.0.9], privilege_then_config_change [fs01]), AR erp01 chan 172.19.0.9 09:12:49, go 09:22:50; da don dau vet |
| 2026-11-30T17:06:14+07:00 | Do FP bo sung (cuoi tuan) | 26/11 11:30 -> 30/11 17:00 (101.50h): 0 alert tuong quan, 0 alert muc>=10; rieng T7-CN 28-29/11 (48h): 0, nhung log nen khong co hoat dong cuoi tuan (0 alert lop 1-2) nen chua kiem tra duoc dang nhap hop le cuoi tuan (100123). File fp-window-3*.txt, baseline-3.txt |

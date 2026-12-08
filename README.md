# D01 – Analyst V2 (Người 3)

## Mục tiêu và phạm vi
Phân tích ngoại tuyến telemetry Sysmon của PoC DLL Side-Loading. Feature Extractor và Detector không đọc nhãn; nhãn CSV chỉ được dùng để đánh giá. V2 là heuristic nhiều lớp và tương quan tiến trình, không tích hợp RF vào pipeline V2. Các mô hình V1 vẫn được giữ làm đối chứng. Không chạy LoaderApp hoặc DLL để tái lập phần Analyst.

## Môi trường và dữ liệu
- Windows, PowerShell, Python 3.14.8 (phiên bản đã ghi nhận ở bước tạo môi trường; kiểm tra lại bằng `--version`).
- `requirements_v2.txt`: 18 gói được ghi từ pip freeze trên máy Analyst. Không dùng file môi trường `.venv` sao chép từ máy khác.
- `raw_logs/sysmon_events.xml`, `sysmon_dataset.evtx`, `sysmon_config.xml`: log và cấu hình do Collector cung cấp.
- `dll_sideloading_dataset_real.csv`: 1.402 quan sát có nhãn; 120 lượt chạy lab.
- `config/lab_baseline.json`: tham chiếu hash và tên proxy đặc thù PoC, lấy từ dataset lab trước đó, không phải trusted baseline độc lập.
- `analyst_real.py`, `feature_extractor.py`, `detector_v2.py`, `evaluate_v2.py`, `sensitivity_v2.py`.

## Tái lập
Mở PowerShell tại thư mục D01_Analyst. Nếu đã có `.venv_new` hoạt động, bỏ qua lệnh tạo và cài môi trường. Các lệnh dưới đây tái lập vào thư mục mới để giữ kết quả cũ. Không cần quyền quản trị để chạy Python ngoại tuyến.

```powershell
python --version
python -m venv .venv_new
.\.venv_new\Scripts\python.exe -m pip install -r requirements_v2.txt
.\.venv_new\Scripts\python.exe --version
.\.venv_new\Scripts\python.exe -m pip freeze
```

```powershell
.\.venv_new\Scripts\python.exe analyst_real.py --input dll_sideloading_dataset_real.csv --output rerun_v1
.\.venv_new\Scripts\python.exe feature_extractor.py --input raw_logs/sysmon_events.xml --config config/lab_baseline.json --output rerun_v2/features_from_xml.csv
.\.venv_new\Scripts\python.exe detector_v2.py --input rerun_v2/features_from_xml.csv --output rerun_v2
.\.venv_new\Scripts\python.exe evaluate_v2.py --predictions rerun_v2/event_predictions_v2.csv --features rerun_v2/features_from_xml.csv --ground-truth dll_sideloading_dataset_real.csv --test-split rerun_v1/test_predictions.csv --output rerun_v2
.\.venv_new\Scripts\python.exe sensitivity_v2.py --input raw_logs/sysmon_events.xml --config config/lab_baseline.json --evaluated rerun_v2/evaluated_events_v2.csv --output rerun_v2/sensitivity
```

`analyst.py` và `dataset_demo_SYNTHETIC.csv` chỉ phục vụ demo schema cũ; không dùng để báo cáo kết quả thực nghiệm.

## Kiểm chứng dữ liệu
```powershell
Get-WinEvent -Path ".\raw_logs\sysmon_dataset.evtx" -Oldest | Group-Object Id | Sort-Object Name | Select-Object Name,Count
Get-ChildItem .\raw_logs -File | Get-FileHash -Algorithm SHA256 | Export-Csv .\rerun_v2\raw_log_integrity.csv -NoTypeInformation -Encoding UTF8
```
Kỳ vọng EVTX/XML: ID 1 = 120, ID 5 = 124, ID 7 = 1.402, tổng 1.646. Khớp số lượng không đồng nghĩa khớp từng trường. SHA256 đối chiếu với bảng dưới, không chứng minh nguồn gốc trước thời điểm ghi hash.

| File | SHA256 |
|---|---|
| sysmon_config.xml | D6980FF465892C6BC92F7AB3BBB6E9285DEE1DAAF31B13060D0F16B402D7E90D |
| sysmon_dataset.evtx | 614C6380DB818B00A5F867AF1939E0C34907F8929762AC597A89A7551CA03B9E |
| sysmon_events.xml | 3C9E319F50CB948D7697A0802FD70268D42DDA42FBF84948D171BEF1F41B0DEB |

## Pipeline
1. XML: xử lý các thẻ Event nối tiếp, lọc ID 7; lấy Computer, EventRecordID, ProcessGuid, PID, thời gian, đường dẫn, SHA256, chữ ký và metadata.
2. Tạo bốn feature `is_signed`, `load_path_abnormal`, `hash_mismatch`, `is_proxy_load` và `hash_status`. Hash không có tham chiếu = not_applicable, khác với match; hash thiếu khi có tham chiếu = missing. Đường dẫn ngoài thư mục hệ thống cấu hình không mặc nhiên độc hại.
3. Detector: kiểm tra chất lượng; chỉ báo integrity/tên proxy; ngữ cảnh chữ ký/đường dẫn; tổng hợp theo Computer + ProcessGuid. Dữ liệu thiếu/chưa xác minh có thể đưa vào REVIEW; không tự coi là an toàn. HIGH là cảnh báo dương tính; REVIEW để kiểm tra thêm; NO_ALERT không có chỉ báo cấu hình; OUT_OF_SCOPE không phải DLL (khi không có vấn đề chất lượng).
4. Evaluation: ghép dự đoán với feature bằng Computer + EventRecordID; đối chiếu CSV gốc bằng khóa telemetry và SHA256, kiểm tra số lần xuất hiện và nhãn nhất quán; tổng hợp run bằng max nhãn/cảnh báo. Test cũ được khôi phục qua PID sau khi kiểm tra ánh xạ duy nhất trong capture.
5. Sensitivity: bỏ từng nhóm chỉ báo trong cấu hình bản sao trong bộ nhớ; không sửa baseline hoặc detector gốc.

## Đầu ra và kiểm tra kỳ vọng
| File trong rerun_v2 (hoặc improved_results đã chạy) | Ý nghĩa |
|---|---|
| features_from_xml.csv | 1.402 dòng; 120 ProcessGuid; không thiếu GUID |
| event_predictions_v2.csv | Mức độ và lý do từng sự kiện |
| alerts_v2.csv | 120 HIGH |
| review_v2.csv | 412 REVIEW |
| process_summary_v2.csv | 120 run, 90 run HIGH |
| detector_summary_v2.json | 750 NO_ALERT, 120 OUT_OF_SCOPE, 0 quality issue |
| evaluation_metrics_v2.csv | Các metric event/run/DLL/test, hai chính sách |
| confusion_matrix_v2.png | Confusion matrix toàn capture |
| scenario_evaluation_v2.csv | Phân rã theo kịch bản |
| evaluated_events_v2.csv | Dự đoán đã ghép nhãn |
| evaluated_processes_v2.csv | Nhãn và cảnh báo theo run |
| errors_v2.csv | FP/FN theo HIGH; chỉ tiêu đề nếu không lỗi |
| evaluation_audit_v2.json | 1.402 matched, 0 unmatched, 23 nhóm khóa lặp/46 event |
| raw_log_integrity.csv | Hash log |
| sensitivity/indicator_sensitivity_v2.csv | Độ nhạy theo cấu hình, event/run |
| sensitivity/sensitivity_notes.json | Phạm vi và cách tính |

HIGH toàn capture: TP=120, FP=0, TN=1282, FN=0; run TP=90, TN=30. HIGH test cũ: TP=36, TN=384. HIGH+REVIEW toàn capture: FP=412, FPR=32,14%, Recall=100%. Sensitivity HIGH: Recall 100%, 25%, 75%, 0% tương ứng nguyên bản, bỏ hash, bỏ proxy, chỉ ngữ cảnh.

## Phạm vi kết luận
Đây là đánh giá hồi cứu cùng lab, nhãn lấy từ CSV gốc, chưa được xác minh độc lập. Tập test cũ không phải kiểm định ngoài PoC vì baseline V2 lấy từ dữ liệu lab trước đó. Chưa có log ứng dụng khác, DLL chưa gặp, cảnh báo Sysmon/Defender thực sự hay cấu hình VM được xác nhận. Không diễn giải 100% thành hiệu năng triển khai thực tế. Xem THREAT_MODEL.md, LIMITATIONS.md, SAFETY_CHECKLIST.md và BAO_CAO_ANALYST_V2.md.

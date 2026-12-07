# NT230.R12.ANTT_Group20
# D01 – Analyst (Người 3)

## Công việc
1. Nhận CSV đã gắn nhãn từ Collector; kiểm tra `run_id`, `variant`, `label` và feature.
2. Chạy luật phát hiện (rule-based), Decision Tree và Random Forest.
3. Chia train/test theo **run_id** để các dòng cùng một lần thí nghiệm không bị rò sang cả hai tập.
4. Xuất metrics, ablation, biểu đồ, dự đoán trên tập test và mức độ quan trọng của các đặc trưng.
5. Đối chiếu baseline Sysmon/Defender nếu Collector đã cung cấp *cờ cảnh báo thực sự*, không lấy Event ID 7 làm mặc định là cảnh báo.

## Cài đặt
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python analyst.py --input dataset_demo_SYNTHETIC.csv --output demo_results
python analyst.py --input dataset_real.csv --output real_results
```

## Schema CSV (1 dòng = 1 quan sát DLL load; `run_id` = 1 lần chạy thí nghiệm)
| Cột | Bắt buộc | Ý nghĩa |
|---|---|---|
| `run_id` | Có | ID duy nhất cho mỗi lần thí nghiệm; mọi event trong cùng run dùng cùng ID |
| `variant` | Có | `benign`, `V1`, `V2`, `V3` |
| `label` | Có | 0 benign / 1 mẫu nghi vấn có kiểm soát |
| `is_signed` | Có | 1 có chữ ký Authenticode; KHÔNG đồng nghĩa chữ ký đáng tin |
| `hash_mismatch` | Có | 1 nếu SHA256 khác hash tham chiếu đã chốt cho *đúng biến thể mong đợi* |
| `load_path_abnormal` | Có | 1 nếu thư mục load nằm ngoài danh sách đường dẫn được phê duyệt cho thử nghiệm |
| `signature_invalid` | Có | 1 nếu xác minh Authenticode không hợp lệ |
| `checkrevocation_failed` | Có | 1 nếu có kết quả kiểm tra thu hồi không thành công; không tự suy diễn từ thiếu log |
| `sysmon_alert` | Không | 1 chỉ khi quy tắc Sysmon/giải pháp giám sát thực sự sinh cảnh báo |
| `defender_alert` | Không | 1 chỉ khi Defender thực sự phát cảnh báo |

Giá trị chưa biết cho các feature có thể để trống, phần mềm sẽ imputing theo training set; baseline sẽ bỏ qua nếu thiếu dữ liệu trên tập test. Không tự điền 0 cho event thiếu bản ghi. Khi nhãn theo *run* nhưng quan sát theo *event*, cần báo rõ đánh giá theo event; nếu mục tiêu là phát hiện run, hãy tổng hợp theo run trước khi đánh giá.

## Đầu ra
- `metrics.csv`: precision, recall, F1, FPR, accuracy, TP/FP/TN/FN.
- `ablation.csv`: bỏ từng feature rồi đo lại RF trên cùng tập test.
- `test_predictions.csv`: dự đoán từng quan sát test.
- `DecisionTree.joblib`, `RandomForest.joblib`: mô hình và danh sách đặc trưng.
- `*_feature_importance.csv`: mức độ quan trọng đặc trưng.
- `metrics.png`: biểu đồ so sánh.
- `metadata.json`: cỡ tập train/test và số run.

## Chú ý nghiên cứu
- Dataset demo là **dữ liệu giả lập để kiểm tra chương trình**, tuyệt đối không ghi vào báo cáo như kết quả thực nghiệm.
- Dataset nhỏ (3 run/variant) không đủ để kết luận độ chính xác, nên tăng số lần chạy độc lập và lặp lại đánh giá theo nhiều seed / nhóm chạy. 20–50 lần thực nghiệm độc lập / biến thể hữu ích hơn so với lặp lại các event trong cùng run.
- Hash mismatch, path abnormal có thể gắn chặt với cách tạo nhãn PoC; điểm quá cao có thể chỉ phản ánh quy trình thí nghiệm. Cần công bố nguy cơ leakage, kiểm thử đường dẫn benign bất thường và DLL benign được cập nhật.
- Self-signed không mặc nhiên xấu và Event ID 7 chỉ là ImageLoad telemetry, không phải cảnh báo tấn công.
- Không tune ngưỡng, features hoặc model dựa trên tập test cuối cùng; dùng validation riêng nếu cần tối ưu.

## Cập nhật từ dataset thật (09/11/2026)

Sử dụng `analyst_real.py` cho file `dll_sideloading_dataset_real.csv`. Bộ code `analyst.py` cũ yêu cầu schema khác (`run_id`, `variant`, `signature_invalid`, `checkrevocation_failed`) và **không chạy trực tiếp** với dataset thật. Xem `KET_QUA_DU_LIEU_THAT.md` và `real_results/` để lấy số liệu thực. Trong dataset hiện tại, 120 ProcessId tương ứng 120 lần chạy, nhưng điều đó không được mặc định đúng cho log thu thập rộng hơn.

```powershell
py analyst_real.py --input dll_sideloading_dataset_real.csv --output real_results
```

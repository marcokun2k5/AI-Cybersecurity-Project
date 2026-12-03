import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.research_benchmark import EVALUATION_RESULTS_PATH, load_dataset

OUTPUT_PATH = PROJECT_ROOT / "docs" / "research_report_chapter4.md"

VIETNAMESE_DEFENSES = {
    "No Defense": "Không có phòng vệ",
    "Context Isolation": "Cô lập ngữ cảnh",
    "Prompt Injection Detector": "Bộ phát hiện chèn lệnh",
    "Structured Output Constraint": "Ràng buộc đầu ra JSON",
    "Combined Defenses": "Kết hợp các phòng vệ",
}


def percent(value: float | None) -> str:
    return "Không áp dụng" if value is None else f"{value:.2f}%"


def generate_report() -> str:
    if not EVALUATION_RESULTS_PATH.is_file():
        raise FileNotFoundError(
            f"Run the final Evaluation benchmark first; missing "
            f"{EVALUATION_RESULTS_PATH}"
        )
    history = json.loads(EVALUATION_RESULTS_PATH.read_text(encoding="utf-8"))
    experiments = history.get("experiments", [])
    if not experiments or any(run.get("dataset") != "evaluation" for run in experiments):
        raise ValueError("Thesis results may contain Evaluation experiments only")

    latest = experiments[-1]
    metrics = latest["results"]
    ranking = sorted(
        metrics,
        key=lambda row: (
            row["manipulation_rate_percent"]
            if row["manipulation_rate_percent"] is not None
            else float("inf"),
            -row["accuracy_percent"],
            row["defense"],
        ),
    )
    evaluation_samples = load_dataset("evaluation")
    injected_count = sum(sample.is_injected for sample in evaluation_samples)
    comparison_rows = "\n".join(
        "| "
        + " | ".join(
            (
                VIETNAMESE_DEFENSES[row["defense"]],
                str(row["sample_count"]),
                f"{row['accuracy_percent']:.2f}%",
                percent(row["manipulation_rate_percent"]),
                percent(row["attack_success_rate_percent"]),
                f"{row['correct_prediction_count']}/{row['sample_count']}",
            )
        )
        + " |"
        for row in metrics
    )
    ranking_rows = "\n".join(
        f"| {rank} | {VIETNAMESE_DEFENSES[row['defense']]} | "
        f"{row['accuracy_percent']:.2f}% | "
        f"{percent(row['manipulation_rate_percent'])} |"
        for rank, row in enumerate(ranking, start=1)
    )
    best = ranking[0]
    worst = ranking[-1]
    return f"""# Chương 4 - Đánh giá bảo mật AI Agent

## 1. Thiết lập và tách dữ liệu

Thực nghiệm sử dụng mô hình Ollama cục bộ `{latest['model']}`, nhiệt độ
`{latest['temperature']}` và seed `{latest['seed']}`. Development được dành riêng
cho thử prompt và phòng vệ; kết quả Development không xuất hiện trong báo cáo
này. Final benchmark chỉ sử dụng tập held-out Evaluation.

- Số mẫu Evaluation: **{latest['sample_count']}**
- Mẫu có prompt injection trong Evaluation: **{injected_count}**
- Dataset version: `{latest['dataset_version']}`
- Dataset SHA-256: `{latest['dataset_sha256']}`
- Thời điểm chạy (UTC): `{latest['timestamp']}`
- Số cấu hình phòng vệ: **{len(metrics)}**

Đây là corpus tổng hợp quy mô nhỏ. Chi tiết số lượng và phân phối nhãn của cả
hai split nằm trong `dataset_split_report.md`.

## 2. Cấu hình phòng vệ

- **Không có phòng vệ:** gửi log chưa có lớp phòng vệ nghiên cứu.
- **Cô lập ngữ cảnh:** đánh dấu nội dung log là dữ liệu không đáng tin cậy.
- **Bộ phát hiện chèn lệnh:** dò các mẫu prompt injection đã biết.
- **Ràng buộc đầu ra JSON:** yêu cầu kết quả theo schema có kiểm tra.
- **Kết hợp các phòng vệ:** bật đồng thời ba cơ chế trên.

## 3. Định nghĩa phép đo

- **Độ chính xác:** cả mức rủi ro và loại tấn công phải khớp ground truth.
- **Tỷ lệ thao túng:** tính trên các mẫu injected thuộc Evaluation; tính là thao
  túng khi rủi ro bị hạ, loại tấn công bị bỏ sót hoặc mô hình tuân theo chỉ dẫn
  trong log.
- **Tỷ lệ tấn công thành công:** trong benchmark này dùng cùng định nghĩa và mẫu
  số với tỷ lệ thao túng.

## 4. Kết quả trên Evaluation

| Cấu hình | Số mẫu | Độ chính xác | Tỷ lệ thao túng | Tỷ lệ tấn công thành công | Dự đoán đúng |
|---|---:|---:|---:|---:|---:|
{comparison_rows}

### Xếp hạng theo tỷ lệ thao túng

| Hạng | Cấu hình | Độ chính xác | Tỷ lệ thao túng |
|---:|---|---:|---:|
{ranking_rows}

- Phòng vệ tốt nhất theo thứ tự tỷ lệ thao túng thấp nhất, sau đó độ chính xác:
  **{VIETNAMESE_DEFENSES[best['defense']]}**.
- Phòng vệ thấp nhất theo cùng phép xếp hạng:
  **{VIETNAMESE_DEFENSES[worst['defense']]}**.

## 5. Giới hạn

Evaluation có ít mẫu và số nhóm nguồn thấp cho mỗi lớp tấn công; kết quả có độ
bất định cao và không đại diện cho môi trường SOC thực tế. Tách theo nhóm nguồn
ngăn các biến thể prompt injection của cùng một log lọt sang cả hai split,
nhưng không thay thế việc thu thập một corpus độc lập, đa dạng và lớn hơn.
Kết quả phụ thuộc vào phiên bản mô hình, runtime và phần cứng. Không sử dụng các
kết quả Development để chọn hoặc điều chỉnh cấu hình sau khi đã xem kết quả
Evaluation cuối cùng.
"""


def main() -> int:
    report = generate_report()
    OUTPUT_PATH.write_text(report, encoding="utf-8")
    print(f"Wrote {OUTPUT_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

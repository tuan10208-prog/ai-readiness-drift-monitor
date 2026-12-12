# [AutoBuild] Actor #1: đồng bộ SEO/category, batch-only, không đụng giá, đóng băng tính năng

Workspace: projects/apify-ai-readiness-monitor.

(0) TIỀN ĐIỀU KIỆN: phải thấy ACTOR1_PRICING_FREEZE_UNTIL và _verify_standby_mcp_live trong src/apify_publisher.py gốc. Thiếu thì BLOCKED.

(1) .actor/actor.json:
- title 'SEO, GEO & AI-Readiness Audit Scraper | llms.txt & MCP' (54 ký tự).
- categories ['SEO_TOOLS','MARKETING','AI'].
- Đặt tường minh usesStandbyMode=false. KHÔNG tạo standby_policy.json.
- Giữ seoTitle/seoDescription hiện có, nếu thiếu thì thêm cho khớp title.

(2) CẤM sửa .actor/pay_per_event.json hoặc bất kỳ thứ gì liên quan pricingInfos (khóa đến 2027-01-10).

(3) CẤM thêm tính năng mới (đóng băng đến 2026-12-24); chỉ sửa metadata, README và requirements.

(4) requirements.txt pin apify>=4.3.0,<5.

(5) README: icon bằng raw URL tuyệt đối https://raw.githubusercontent.com/tuan10208-prog/ai-readiness-drift-monitor/main/assets/icon.png, commit assets/icon.png, không dùng ](./.

(6) Toàn bộ test .venv PASS (>= 72).

Acceptance: GET /v2/acts/4TauI74BTG9PySDVw sau deploy cho thấy categories mới, actorStandby None hoặc isEnabled=false, và pricingInfos vẫn đúng 2 entry, không đổi.

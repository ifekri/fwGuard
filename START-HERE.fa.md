# راهنمای استفاده از بسته مشخصات FWGuard

این بسته برای تحویل مستقیم به یک مدل برنامه‌نویس آماده شده است؛ **حاوی کد برنامهٔ نهایی نیست**. فایل‌ها به انگلیسی نوشته شده‌اند تا الزامات فنی، قراردادهای API، شرایط آزمون و معماری برای مدل‌های کدنویسی روشن و بدون ابهام باشند.

## روش استفاده

۱. تمام فایل‌های این پوشه را در ریشهٔ یک پروژهٔ جدید قرار دهید.  
۲. به مدل بگویید ابتدا `docs/00-AGENT-INSTRUCTIONS.md` و سپس `README.md` و همهٔ فایل‌های ارجاع‌داده‌شده را بخواند.  
۳. از مدل بخواهید از مرحلهٔ صفر در `docs/20-IMPLEMENTATION-PLAN.md` شروع کند؛ ابتدا اسکلت Rust و آزمون‌های غیرمخرب، سپس موتور فایروال، سازوکار بازیابی و بعد رابط مدیریتی را بسازد.  
۴. مدل نباید تا زمانی که آزمون قطع‌نشدن SSH، rollback و هم‌زیستی سرویس‌ها پاس نشده است، پروژه را «آمادهٔ نصب روی سرور واقعی» معرفی کند.

## متن پیشنهادی برای شروع مدل

> Read every Markdown file in this specification pack. Treat P0 requirements and safety invariants as binding. Implement only the current phase in the implementation plan. Build a Rust-only Cargo workspace. Write real, deterministic tests alongside each change. Do not claim a feature is complete without passing its acceptance criteria. First produce an implementation map, identify conflicts across specs, and implement Phase 0 and Phase 1 in small reviewable commits. Never run destructive firewall commands on my host without my explicit instruction.

## نکته مهم

هدف، ساخت محصولی مستقل با پشتیبانی واقعی از Ubuntu و Debian است. در سرورهایی که UFW، فایروال دیگر، Docker، VPN یا ابزارهای مدیریت شبکه فعال‌اند، تشخیص تعارض و جلوگیری از قطع دسترسی بر سریع‌بودن نصب اولویت دارد. تمام کد اجرایی پروژه باید Rust باشد؛ وجود فایل‌های تعریف سرویس systemd، فایل‌های پیکربندی و بسته‌بندی سیستم‌عامل به‌عنوان کد برنامه محسوب نمی‌شود.

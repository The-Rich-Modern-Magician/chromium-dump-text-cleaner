# Chromium Dump Text Cleaner & Deduplicator

<div dir="rtl" lang="ar">

أداة سطر أوامر بلغة **Python** لاستخراج وتنظيف النصوص الطبيعية متعددة اللغات (العربية، اليابانية، المنغولية، وغيرها) من تفريغ ذاكرة المتصفحات المبنية على نواة Chromium (مثل Brave و Chrome) مع إزالة التكرار الناتج عن سجل الكتابة.

</div>

A lightweight, zero-dependency Python CLI tool for cleaning, filtering, and deduplicating rescued multilingual text blocks from crashed Chromium-based browser memory dumps (Brave, Chrome, Edge).

---

## Features / المميزات / 主な機能

- **Browser Noise Removal**: Strips minified JS, CSS rules, SVG path coordinates, OpenGL/WebGL extension logs, and CSP headers.
- **Encoding & Mojibake Defense**: Detects UTF-16LE ASCII misalignment (CJK Extension A artifacts) and corrupted binary sequences.
- **Multilingual Preservation**: Explicitly protects Arabic (`U+0600`–`U+06FF`), Japanese (`U+3040`–`U+9FFF`), Traditional Mongolian (`U+1800`–`U+18AF`), Lao, Sinhala, and Cyrillic scripts.
- **45-Char Mid-Text Fingerprinting**: Merges partial IME typing histories and chunks with corrupted leading/trailing bytes into the longest intact text.

---

## Usage / طريقة الاستخدام / 使い方

### 1. Basic Cleaning & Deduplication
```bash
python3 dump_text_cleaner.py -i raw_dump_extract.txt -o ./cleaned_output
```

### 2. Optional Keyword-Based Categorization
```bash
python3 dump_text_cleaner.py -i raw_dump_extract.txt -o ./cleaned_output -c categories.example.json
```

### License

MIT License — Copyright (c) 2026 The-Rich-Modern-Magician

---

📝 **Read Full Trilingual Paper on DEV Community:**
[Case Study #02: Rescuing & Deduplicating Multilingual Text from Crashed Chromium Memory Dumps](https://dev.to/therichmodernmagician/case-study-02-rescuing-deduplicating-multilingual-text-from-crashed-chromium-memory-dumps-i3o)

🔗 **Official Hub & Sovereign Engine IP:**
[The Rich Modern Magician Official | Linktree](https://linktr.ee/therichmodernmagician)

#!/usr/bin/env python3
"""
[AR] أداة استخراج وتنظيف النصوص متعددة اللغات من تفريغ ذاكرة المتصفح (Chromium/Brave)
[EN] Multilingual Text Cleaner & Deduplicator for Browser Memory Dumps (Chromium/Brave)
[JA] Chromium系ブラウザ（Brave等）のメモリダンプ向け多言語テキスト精製・重複統合ツール
"""

import argparse
import json
import os
import re
import unicodedata
from urllib.parse import unquote

# [AR] أنماط استبعاد مخلفات المتصفح والأكواد البرمجية وبيانات SVG و WebGL
# [EN] Noise patterns: browser internals, minified JS, SVG paths, WebGL logs, and CSP headers
# [JA] 除外パターン：ブラウザ内部UI、圧縮JS、SVG座標、WebGLログ、CSPヘッダ等
NOISE_PATTERNS = [
    r'^(?:chrome|https?|ldap|blob|data|file):\/\/',
    r'^(?:child-src|default-src|script-src|Content-Security-Policy)',
    r'^&(?:sca_esv|sxsrf)=',
    r'^ttps?:\/\/',
    r'^(?:trusted-|json-prune|json-edit|jsonl-edit|rmnt,|acs,|aeld,|aost,|no-fetch-if|no-xhr-if|abort-current-script|abort-on-stack-trace|remove-node-text|remove-cookie|prevent-fetch|spoof-css|set-cookie|set-local-storage|set-session-storage|set,)',
    r'(?:function\s*\(|=>|const\s+|let\s+|var\s+|else\s+if\s*\(|XMLHttpRequest|OneTrust|IVS WASM|Object\.defineProperty|document\.|window\.)',
    r'\b(?:undefined|null|NaN|typeof|instanceof|async\s+function|await\s+|export\s+(?:default|class|function)|import\s+\{)\b',
    r'\b(?:ERROR|WARN|INFO|DEBUG|FATAL|Exception|Traceback|at\s+[A-Za-z0-9_.]+\s*\()\b',
    r'\b(?:chromium|brave-core|mozilla|webkit|blink|v8|wasm|localhost|127\.0\.0\.1)\b',
    r'\b(?:deprecated|boolean|integer|string|struct|enum|namespace|typedef|nullptr)\b',
    r'"[^"]+"\s*:\s*(?:"[^"]*"|\d+|true|false|null|\[|\{)',
    r'\b(?:reloadSkippedAt|RecoverySegmentsAt|allBackupsAdLaden|backupCommitReason|playerState\.setSrc|adBreakEndedAt|playerBufferState|gapJumpStuckTicks|inAdNudges|backupColdTokenFetches|BackupTokensSignedOut)\b',
    r'\b(?:reinit|response\.status|statusText|headers:\s*response\.headers)\b',
    r'//\s*(?:when|an older|worker is|keep|skip)',
    r'\$\{Date\.now\(\)|\.toFixed\(\d+\)\s*\+\s*[\'"]',
    r'^(?:[a-z]+_){2,}[a-z]+|(?:[a-z]+[A-Z][a-z]+){2,}',
    r'(?:where\(\.leo-|leo-menu-|var\(--leo-|\.leo-|svelte-|:host|@keyframes|font-family:|grid-auto-columns:)',
    r'</div>|<div\s+|data-v-[a-z0-9]+|class="home__|</td>|</tr>|<tr\s+data-v-|clip-rule=|</svg>|<family>',
    r'[MLC]\d+\.\d+\s+\d+\.\d+(?:[MLCHVZmlchvz]\d+|[a-zA-Z]-?\d+\.\d+|\s+\d+\.\d+C)',
    r'(?:GL_EXT_|GL_OES_|GL_NV_|GL_KHR_|GL_OVR_|GL_[A-Z0-9_]+|EGL_[A-Z0-9_]+)',
    r'x264\s*-\s*core\s*\d+|H\.264/MPEG-4\s*AVC\s*codec',
    r'^[0-9A-Fa-f]{16,}:|[^\s]{45,}',
    r'(?:trust\s+(?:rsa|ecc)|root\s+ca|subca|cert\s+202\d|OCSP Responder)',
    r'^(?:Copyright\s*\(c\)|All rights reserved|Licensed under the|SPDX-License-Identifier)',
    r'^(?:Sets whether|Returns a Promise|A boolean that determines|How to draw the input method|Maximum (?:time|distance) allowed between two clicks|Hint to help the desktop environment understand|Whether |The default |The amount |The width |The text |The style |The position |The horizontal |The vertical |The time |The event |The widget |The action |The reaction |The column |Override for |Set a hint |Display a second |Accept alternate |Accept deprecated |Speeds up Gtk|Rescan configuration|If TRUE,)',
    r'Virtual core XTEST keyboard|USB Keyboard Consumer Control|privileged pages,\s*offscreen documents,\s*extension iframes',
    r'(?:[\xc0-\xff][A-Za-z0-9\x80-\xff]){5,}',
    r'(.{2,8})\1{3,}',
    r'([A-Za-z0-9\x80-\xff\)]){3,}\1{4,}',
]

COMPILED_NOISE = [re.compile(p, re.IGNORECASE) for p in NOISE_PATTERNS]
MOJIBAKE_PATTERN = re.compile(r'(?:Ã[\x80-\xBF]|â[\x80-\xBF]{1,2}|Ø[\x80-\xBF]|Ù[\x80-\xBF]|ç´¢|ï¼|\ufffd)')


def is_garbled_or_code(text: str) -> bool:
    # [AR] التحقق من تشوه الترميز (Mojibake) أو أخطاء قراءة UTF-16LE أو الأكواد البرمجية
    # [EN] Detects mojibake, UTF-16LE misread artifacts (CJK Ext-A), or source code syntax
    # [JA] 文字化け、UTF-16LE誤読によるCJK拡張A化け、およびソースコード構文の検出
    if MOJIBAKE_PATTERN.search(text):
        return True
    if sum(1 for c in text if ord(c) < 32 and c not in '\n\r\t') > 2:
        return True
    if any(unicodedata.category(c) in ('Cc', 'Co', 'Cn', 'Cs') and ord(c) not in (9, 10, 13) for c in text):
        return True
    if re.search(r'(.)\1{6,}', text) or text.count('ÿ') >= 3 or text.count('~') >= 5 or text.count('|') >= 8:
        return True
    if '++' in text or ('+' in text and text.count('+') > len(text) * 0.1):
        return True

    # [AR] كشف الرموز الصينية الناتجة عن التفسير الخاطئ لترميز UTF-16LE
    # [EN] Detect UTF-16LE ASCII bytes misread as CJK Unified Ideographs Extension A
    # [JA] UTF-16LEのASCIIバイト列を漢字として誤読したCJK拡張Aの検出
    if sum(1 for c in text if '\u3400' <= c <= '\u4dbf') >= 3:
        return True
    if len(text) >= 15:
        kanji_count = sum(1 for c in text if '\u4e00' <= c <= '\u9fff')
        kana_count = sum(1 for c in text if '\u3040' <= c <= '\u30ff')
        if kanji_count > len(text) * 0.7 and kana_count == 0 and ' ' not in text:
            return True

    # [AR] استبعاد الكتل القصيرة التي تخلط 4 أنظمة كتابة غير مترابطة أو أكثر
    # [EN] Reject short blocks mixing 4 or more unrelated Unicode scripts
    # [JA] 短いブロック内に無関係なUnicode文字体系が4種以上混在するものを除外
    if len(text) < 300:
        scripts = {unicodedata.name(ch, "").split()[0] for ch in text if ch.isalpha() and unicodedata.name(ch, "")}
        if len(scripts) >= 4:
            return True

    # [AR] فحص نسبة الحروف إلى الرموز لضمان سلامة النصوص البشرية الطبيعية
    # [EN] Character vs. symbol ratio check for natural human language
    # [JA] 自然な人間の文章であることを確認するための文字・記号比率チェック
    total_len = len(text)
    letters = sum(1 for c in text if c.isalpha())
    digits = sum(1 for c in text if c.isdigit())
    symbols = total_len - letters - digits - sum(1 for c in text if c.isspace())

    if letters / total_len < 0.55 or symbols / total_len > 0.20:
        return True

    latin_chars = sum(1 for c in text if 'A' <= c <= 'Z' or 'a' <= c <= 'z')
    if latin_chars / total_len > 0.85:
        words = text.split()
        if len(words) < 3 or (sum(len(w) for w in words) / len(words)) > 11.0:
            return True

    return False


def clean_single_block(raw: str, min_length: int = 15) -> str | None:
    # [AR] تنظيف الكتلة النصية الواحدة مع الحفاظ على العربية واليابانية والمنغولية واللاوية
    # [EN] Cleans artifacts from a single chunk while preserving Arabic, Japanese, Mongolian, Lao, etc.
    # [JA] アラビア語・日本語・モンゴル文字・ラオス語等を保護しつつ単一ブロックのゴミを除去
    s = raw.strip()
    if not s or len(s) < min_length:
        return None

    if any(tag in s for tag in ("%0A", "%0a", "%20", "%E3%", "%D8%")):
        try:
            s = unquote(s).replace("+", " ").strip()
        except Exception:
            pass

    for param in ('&sca_esv=', '&sxsrf='):
        if param in s:
            s = s.split(param)[0].strip()

    s = re.sub(
        r'^[^\w\s\u1800-\u18af\u3040-\u30ff\u4e00-\u9faf\u0600-\u06ff\u0d80-\u0dff\u0900-\u097f「『【（《〈"“\'#]+',
        '',
        s,
    ).strip()
    s = re.sub(r'^[ÍÒÏü¹õóýð\x80-\x9f]+(?=[A-Za-z])', '', s).strip()
    s = re.sub(r'\s+[ðýõóüÏÒâÃ]+$', '', s).strip()
    s = re.sub(r'(?<=[a-zA-Z0-9\.!?])[ðýõóüÏÒâÃ]+$', '', s).strip()

    if len(s) < min_length:
        return None

    # [AR] إزالة التكرار الداخلي المزدوج في نفس الفقرة
    # [EN] Resolve internal doubling within a single block
    # [JA] 1ブロック内で文章が2回連続重複している箇所の解消
    mid = len(s) // 2
    for offset in range(-3, 4):
        split_idx = mid + offset
        if 15 < split_idx < len(s) - 10:
            p1, p2 = s[:split_idx].strip(), s[split_idx:].strip()
            min_len = min(len(p1), len(p2))
            if min_len > 15 and p1[:min_len - 2].lower() == p2[:min_len - 2].lower():
                s = p1
                break

    for pattern in COMPILED_NOISE:
        if pattern.search(s):
            return None
    if is_garbled_or_code(s):
        return None

    return s


def normalize_compare(text: str) -> str:
    return re.sub(r'\s+', ' ', text.strip().lower())


def deduplicate_blocks(blocks: list[str], min_length: int = 15) -> list[str]:
    # [AR] دمج النصوص المكررة والجزئية والاحتفاظ بالنسخة الأطول والأكثر اكتمالاً
    # [EN] Merges partial typing histories and near-duplicates via substring and 45-char mid-fingerprint
    # [JA] 包含一致および中盤45文字の指紋一致により入力途中の断片や重複を最長版へ統合
    blocks.sort(key=len, reverse=True)
    kept_blocks: list[str] = []

    for cand in blocks:
        norm_cand = normalize_compare(cand)
        if len(norm_cand) < min_length:
            continue

        is_dup = False
        for i, exist in enumerate(kept_blocks):
            norm_exist = normalize_compare(exist)

            if norm_cand in norm_exist:
                is_dup = True
                break
            if norm_exist in norm_cand:
                kept_blocks[i] = cand
                is_dup = True
                break

            if len(norm_cand) > 65 and len(norm_exist) > 65:
                if norm_cand[15:60] == norm_exist[15:60]:
                    if len(cand) > len(exist):
                        kept_blocks[i] = cand
                    is_dup = True
                    break

        if not is_dup:
            kept_blocks.append(cand)

    return kept_blocks


def main():
    # [AR] نقطة الدخول الرئيسية وتشغيل معالجة الملفات عبر سطر الأوامر
    # [EN] Main CLI entry point
    # [JA] コマンドライン実行のメインエントリーポイント
    parser = argparse.ArgumentParser(
        description="Multilingual Text Cleaner & Deduplicator for Browser Memory Dumps."
    )
    parser.add_argument("-i", "--input", required=True, help="Path to raw input text file")
    parser.add_argument("-o", "--output-dir", default="./cleaned_output", help="Directory for cleaned output files")
    parser.add_argument("--delimiter", default="=" * 40, help="Delimiter separating raw blocks")
    parser.add_argument("--min-length", type=int, default=15, help="Minimum character length to keep")
    parser.add_argument("-c", "--categories", help="Optional JSON file mapping filenames to keywords")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print(f"Error: Input file not found -> {args.input}")
        return

    os.makedirs(args.output_dir, exist_ok=True)

    with open(args.input, encoding="utf-8", errors="ignore") as f:
        raw_blocks = f.read().split(args.delimiter)

    cleaned_candidates = [res for raw in raw_blocks if (res := clean_single_block(raw, args.min_length))]
    kept_blocks = deduplicate_blocks(cleaned_candidates, args.min_length)
    sep = "\n\n" + ("-" * 60) + "\n\n"

    if args.categories and os.path.exists(args.categories):
        with open(args.categories, encoding="utf-8") as cf:
            cat_rules: dict[str, list[str]] = json.load(cf)

        buckets: dict[str, list[str]] = {fname: [] for fname in cat_rules}
        buckets["uncategorized.txt"] = []

        for text in kept_blocks:
            tl = text.lower()
            matched = False
            for fname, keywords in cat_rules.items():
                if any(kw.lower() in tl for kw in keywords):
                    buckets[fname].append(text)
                    matched = True
                    break
            if not matched:
                buckets["uncategorized.txt"].append(text)

        for fname, items in buckets.items():
            if not items:
                continue
            out_path = os.path.join(args.output_dir, fname)
            with open(out_path, "w", encoding="utf-8") as out:
                out.write(sep.join(items))
            print(f"Saved {fname}: {len(items):,} blocks ({sum(len(x) for x in items):,} chars)")
    else:
        out_path = os.path.join(args.output_dir, "cleaned_texts.txt")
        with open(out_path, "w", encoding="utf-8") as out:
            out.write(sep.join(kept_blocks))
        print(f"Saved {out_path}: {len(kept_blocks):,} blocks ({sum(len(x) for x in kept_blocks):,} chars)")

    print(f"\nDone! Raw blocks: {len(raw_blocks):,} -> Cleaned & deduplicated: {len(kept_blocks):,}")


if __name__ == "__main__":
    main()


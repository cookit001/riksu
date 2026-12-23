export const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>BiteRoute &mdash; Fresh Food Delivery in Victoria Island</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@500;600;700&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg: #f7f7f5;
      --surface: #ffffff;
      --surface-soft: #f1f1ed;
      --border: #e7e7e2;
      --border-strong: #d5d5ce;
      --text: #141413;
      --text-muted: #5a5a54;
      --text-subtle: #7c7c74;
      --accent: #0e9f6e;
      --accent-hover: #0a8259;
      --accent-soft: #ecfdf5;
      --accent-border: #a7f3d0;
      --warn-soft: #fff7ed;
      --warn-border: #fed7aa;
      --warn-text: #9a3412;
      --shadow-card: 0 1px 2px rgba(20, 20, 19, 0.04), 0 6px 20px rgba(20, 20, 19, 0.035);
      --shadow-hover: 0 4px 12px rgba(20, 20, 19, 0.06), 0 16px 34px rgba(20, 20, 19, 0.075);
      --font-display: "Plus Jakarta Sans", "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
      --font-sans: "Inter", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
      --radius-xl: 20px;
      --radius-lg: 16px;
      --radius-md: 12px;
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    html {
      scroll-behavior: smooth;
      overflow-x: clip;
    }

    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
      overflow-x: clip;
    }

    button, input {
      font-family: inherit;
    }

    /* Sticky Top Navbar */
    .navbar {
      position: sticky;
      top: 0;
      z-index: 40;
      background: rgba(255, 255, 255, 0.94);
      backdrop-filter: blur(14px);
      border-bottom: 1px solid var(--border);
    }

    .navbar-inner {
      max-width: 1220px;
      margin: 0 auto;
      padding: 13px 24px;
      display: flex;
      align-items: center;
      gap: 16px;
      flex-wrap: wrap;
    }

    .brand {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      text-decoration: none;
      color: var(--text);
      font-family: var(--font-display);
      font-weight: 700;
      font-size: 1.18rem;
      letter-spacing: -0.03em;
      flex-shrink: 0;
    }

    .brand-mark {
      width: 34px;
      height: 34px;
      border-radius: 10px;
      background: linear-gradient(145deg, #10b981 0%, #0e9f6e 100%);
      color: #ffffff;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 2px 10px rgba(14, 159, 110, 0.28);
    }

    .address-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 7px 14px;
      border-radius: 999px;
      background: var(--surface-soft);
      border: 1px solid var(--border);
      font-size: 0.84rem;
      font-weight: 500;
      color: var(--text);
      white-space: nowrap;
    }

    .address-pill strong {
      font-weight: 600;
    }

    .address-pill svg {
      color: var(--accent);
      flex-shrink: 0;
    }

    .search-wrap {
      position: relative;
      flex: 1 1 240px;
      min-width: 190px;
      max-width: 400px;
      margin-left: auto;
    }

    .search-wrap svg {
      position: absolute;
      left: 13px;
      top: 50%;
      transform: translateY(-50%);
      color: var(--text-subtle);
      pointer-events: none;
    }

    .search-input {
      width: 100%;
      padding: 9px 14px 9px 39px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-size: 0.88rem;
      outline: none;
      transition: border-color 0.15s ease, background 0.15s ease, box-shadow 0.15s ease;
    }

    .search-input::placeholder {
      color: var(--text-subtle);
    }

    .search-input:focus {
      border-color: var(--accent);
      background: var(--surface);
      box-shadow: 0 0 0 3px rgba(14, 159, 110, 0.12);
    }

    .cart-btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 8px 14px;
      border-radius: 999px;
      border: 1px solid var(--text);
      background: var(--text);
      color: #ffffff;
      font-size: 0.86rem;
      font-weight: 600;
      cursor: pointer;
      transition: opacity 0.15s ease;
      flex-shrink: 0;
    }

    .cart-btn:hover {
      opacity: 0.92;
    }

    .cart-count {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-width: 22px;
      height: 22px;
      padding: 0 6px;
      border-radius: 999px;
      background: var(--accent);
      color: #ffffff;
      font-size: 0.76rem;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      transition: transform 0.18s ease;
    }

    .cart-count.bump {
      transform: scale(1.22);
    }

    /* Main Layout */
    .container {
      max-width: 1220px;
      margin: 0 auto;
      padding: 28px 24px 56px;
    }

    /* Active Order Banner */
    .order-banner {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-xl);
      padding: 16px 20px;
      box-shadow: var(--shadow-card);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 18px;
      flex-wrap: wrap;
      margin-bottom: 34px;
      position: relative;
      overflow: hidden;
    }

    .order-banner::before {
      content: "";
      position: absolute;
      left: 0;
      top: 0;
      bottom: 0;
      width: 4px;
      background: var(--accent);
    }

    .order-main {
      display: flex;
      align-items: center;
      gap: 16px;
      flex: 1 1 440px;
      min-width: 0;
    }

    .order-thumb {
      width: 56px;
      height: 56px;
      border-radius: 12px;
      object-fit: cover;
      border: 1px solid var(--border);
      flex-shrink: 0;
    }

    .order-info {
      display: flex;
      flex-direction: column;
      gap: 8px;
      min-width: 0;
      flex: 1;
    }

    .order-headline {
      display: flex;
      align-items: center;
      gap: 9px;
      flex-wrap: wrap;
      font-family: var(--font-display);
      font-size: 0.96rem;
      font-weight: 600;
      letter-spacing: -0.015em;
      color: var(--text);
    }

    .live-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--accent);
      box-shadow: 0 0 0 0 rgba(14, 159, 110, 0.55);
      animation: pulse-dot 2s infinite;
      flex-shrink: 0;
    }

    @keyframes pulse-dot {
      0% { box-shadow: 0 0 0 0 rgba(14, 159, 110, 0.55); }
      70% { box-shadow: 0 0 0 7px rgba(14, 159, 110, 0); }
      100% { box-shadow: 0 0 0 0 rgba(14, 159, 110, 0); }
    }

    .order-progress {
      display: flex;
      align-items: center;
      gap: 10px;
      max-width: 440px;
      font-size: 0.76rem;
      font-weight: 500;
      color: var(--text-muted);
    }

    .stage {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      white-space: nowrap;
    }

    .stage.active {
      color: var(--accent-hover);
      font-weight: 600;
    }

    .stage-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--accent);
    }

    .stage-line {
      flex: 1;
      height: 2px;
      border-radius: 999px;
      background: var(--accent);
      min-width: 24px;
    }

    .help-btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 10px 18px;
      border-radius: 10px;
      border: 1px solid var(--accent-border);
      background: var(--accent-soft);
      color: var(--accent-hover);
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
      white-space: nowrap;
    }

    .help-btn:hover {
      background: #d1fae5;
      border-color: #6ee7b7;
    }

    /* Section Headings */
    .section-head {
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 20px;
      flex-wrap: wrap;
    }

    .section-title {
      margin: 0;
      font-family: var(--font-display);
      font-size: 1.5rem;
      font-weight: 700;
      letter-spacing: -0.025em;
      color: var(--text);
    }

    .section-sub {
      margin: 3px 0 0;
      font-size: 0.92rem;
      color: var(--text-muted);
    }

    .menu-meta-pill {
      font-size: 0.8rem;
      font-weight: 500;
      color: var(--text-muted);
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 5px 13px;
      font-variant-numeric: tabular-nums;
    }

    /* Menu Grid */
    .menu-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 22px;
      margin-bottom: 52px;
    }

    .food-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      overflow: hidden;
      box-shadow: var(--shadow-card);
      display: flex;
      flex-direction: column;
      transition: transform 0.2s ease, box-shadow 0.2s ease, border-color 0.2s ease;
    }

    .food-card:hover {
      transform: translateY(-3px);
      box-shadow: var(--shadow-hover);
      border-color: var(--border-strong);
    }

    .food-card.hidden {
      display: none;
    }

    .food-art {
      position: relative;
      height: 196px;
      overflow: hidden;
      background: var(--surface-soft);
    }

    .food-art::after {
      content: "";
      position: absolute;
      inset: 0;
      background: linear-gradient(to top, rgba(20, 20, 19, 0.42) 0%, rgba(20, 20, 19, 0) 52%);
      pointer-events: none;
    }

    .food-img {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
      transition: transform 0.45s cubic-bezier(0.22, 1, 0.36, 1);
    }

    .food-card:hover .food-img {
      transform: scale(1.045);
    }

    .food-tag {
      position: absolute;
      top: 12px;
      left: 12px;
      z-index: 2;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.94);
      backdrop-filter: blur(6px);
      font-size: 0.72rem;
      font-weight: 600;
      color: var(--text);
      box-shadow: 0 2px 8px rgba(20, 20, 19, 0.14);
    }

    .food-time {
      position: absolute;
      bottom: 12px;
      right: 12px;
      z-index: 2;
      padding: 4px 10px;
      border-radius: 999px;
      background: rgba(20, 20, 19, 0.8);
      backdrop-filter: blur(6px);
      color: #ffffff;
      font-size: 0.72rem;
      font-weight: 500;
      font-variant-numeric: tabular-nums;
    }

    .food-body {
      padding: 16px 18px 18px;
      display: flex;
      flex-direction: column;
      flex: 1;
    }

    .food-title-row {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 6px;
    }

    .food-title {
      margin: 0;
      font-family: var(--font-display);
      font-size: 1rem;
      font-weight: 600;
      letter-spacing: -0.015em;
      line-height: 1.3;
      color: var(--text);
    }

    .rating-pill {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--surface-soft);
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--text);
      font-variant-numeric: tabular-nums;
      flex-shrink: 0;
    }

    .rating-pill svg {
      color: #d97706;
    }

    .food-desc {
      margin: 0 0 16px;
      font-size: 0.84rem;
      color: var(--text-muted);
      line-height: 1.48;
      flex: 1;
    }

    .food-foot {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding-top: 12px;
      border-top: 1px solid var(--surface-soft);
    }

    .food-price {
      font-family: var(--font-display);
      font-size: 1.05rem;
      font-weight: 700;
      letter-spacing: -0.02em;
      font-variant-numeric: tabular-nums;
      color: var(--text);
    }

    .add-btn {
      padding: 7px 14px;
      border-radius: 9px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      font-size: 0.83rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
    }

    .add-btn:hover {
      background: var(--accent-soft);
      border-color: var(--accent);
      color: var(--accent-hover);
    }

    .add-btn.added {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }

    .empty-search {
      display: none;
      grid-column: 1 / -1;
      background: var(--surface);
      border: 1px dashed var(--border-strong);
      border-radius: var(--radius-lg);
      padding: 36px 24px;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.94rem;
    }

    .empty-search.visible {
      display: block;
    }

    /* Full-Width Consumer Support Chat Section */
    .support-wrap {
      max-width: 820px;
      margin: 0 auto;
    }

    .support-wrap .section-head {
      text-align: left;
    }

    .chat-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-xl);
      box-shadow: var(--shadow-card);
      display: flex;
      flex-direction: column;
      overflow: hidden;
      transition: box-shadow 0.25s ease, border-color 0.25s ease;
    }

    .chat-card.highlight {
      border-color: var(--accent);
      box-shadow: 0 0 0 4px rgba(14, 159, 110, 0.14), var(--shadow-hover);
    }

    .chat-header {
      padding: 18px 22px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      background: var(--surface);
    }

    .chat-title-wrap {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .support-avatar {
      width: 40px;
      height: 40px;
      border-radius: 12px;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      color: var(--accent-hover);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .chat-title {
      margin: 0;
      font-family: var(--font-display);
      font-size: 1.02rem;
      font-weight: 700;
      letter-spacing: -0.015em;
    }

    .chat-subtitle {
      margin: 2px 0 0;
      font-size: 0.8rem;
      color: var(--text-muted);
    }

    .online-badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 5px 11px;
      border-radius: 999px;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      color: var(--accent-hover);
      font-size: 0.72rem;
      font-weight: 600;
      letter-spacing: 0.04em;
      white-space: nowrap;
    }

    .online-badge-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--accent);
    }

    .order-context-bar {
      padding: 10px 22px;
      background: #fafaf8;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      font-size: 0.8rem;
      color: var(--text-muted);
      flex-wrap: wrap;
    }

    .order-context-left {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-weight: 500;
      color: var(--text);
    }

    .context-mini-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: var(--accent);
      flex-shrink: 0;
    }

    .chat-thread {
      padding: 20px 22px;
      display: flex;
      flex-direction: column;
      gap: 13px;
      min-height: 240px;
      max-height: 380px;
      overflow-y: auto;
      background: var(--bg);
      scrollbar-width: thin;
      scrollbar-color: #d4d4cc transparent;
    }

    .chat-thread::-webkit-scrollbar {
      width: 6px;
    }
    .chat-thread::-webkit-scrollbar-track {
      background: transparent;
    }
    .chat-thread::-webkit-scrollbar-thumb {
      background: #d4d4cc;
      border-radius: 999px;
    }

    .msg-row {
      display: flex;
      flex-direction: column;
      gap: 4px;
      max-width: 82%;
    }

    .msg-row.user {
      align-self: flex-end;
      align-items: flex-end;
    }

    .msg-row.assistant,
    .msg-row.notice,
    .msg-row.pending {
      align-self: flex-start;
      align-items: flex-start;
    }

    .msg-meta {
      font-size: 0.72rem;
      font-weight: 500;
      color: var(--text-subtle);
      padding: 0 4px;
    }

    .msg-bubble {
      padding: 12px 15px;
      border-radius: 15px;
      font-size: 0.91rem;
      line-height: 1.5;
      white-space: pre-wrap;
      word-break: break-word;
    }

    .msg-row.user .msg-bubble {
      background: var(--text);
      color: #ffffff;
      border-bottom-right-radius: 4px;
    }

    .msg-row.assistant .msg-bubble {
      background: var(--surface);
      color: var(--text);
      border: 1px solid var(--border);
      border-bottom-left-radius: 4px;
      box-shadow: 0 1px 2px rgba(20, 20, 19, 0.03);
    }

    .msg-row.notice .msg-bubble {
      background: var(--warn-soft);
      color: var(--warn-text);
      border: 1px solid var(--warn-border);
      border-bottom-left-radius: 4px;
    }

    .msg-row.pending .msg-bubble {
      background: var(--surface);
      color: var(--text-muted);
      border: 1px dashed var(--border-strong);
      font-style: italic;
    }

    .chat-controls {
      padding: 16px 22px 20px;
      border-top: 1px solid var(--border);
      background: var(--surface);
    }

    .chips-label {
      font-size: 0.7rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--text-subtle);
      margin-bottom: 9px;
    }

    .quick-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 14px;
    }

    .chip-btn {
      padding: 7px 13px;
      border-radius: 999px;
      border: 1px solid var(--border-strong);
      background: var(--bg);
      color: var(--text);
      font-size: 0.8rem;
      font-weight: 500;
      cursor: pointer;
      transition: border-color 0.14s ease, background 0.14s ease, color 0.14s ease;
    }

    .chip-btn:hover:not(:disabled) {
      border-color: var(--accent);
      background: var(--accent-soft);
      color: var(--accent-hover);
    }

    .chip-btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .composer {
      display: flex;
      gap: 10px;
      align-items: center;
    }

    .composer-input {
      flex: 1;
      min-width: 0;
      padding: 12px 15px;
      border-radius: 10px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      font-size: 0.92rem;
      outline: none;
      transition: border-color 0.15s ease, box-shadow 0.15s ease;
    }

    .composer-input:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(14, 159, 110, 0.12);
    }

    .send-btn {
      padding: 12px 24px;
      border-radius: 10px;
      border: none;
      background: var(--accent);
      color: #ffffff;
      font-size: 0.91rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s ease, opacity 0.15s ease;
      white-space: nowrap;
      flex-shrink: 0;
    }

    .send-btn:hover:not(:disabled) {
      background: var(--accent-hover);
    }

    .send-btn:disabled {
      opacity: 0.6;
      cursor: wait;
    }

    /* Clean Consumer Footer */
    .footer {
      border-top: 1px solid var(--border);
      background: var(--surface);
      margin-top: 16px;
    }

    .footer-inner {
      max-width: 1220px;
      margin: 0 auto;
      padding: 20px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 14px;
      flex-wrap: wrap;
      font-size: 0.82rem;
      color: var(--text-subtle);
    }

    .footer-links {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .footer-links a {
      color: var(--text-muted);
      text-decoration: none;
      transition: color 0.14s ease;
    }

    .footer-links a:hover {
      color: var(--text);
    }

    .footer-links a.ops-link {
      color: var(--text-subtle);
      font-size: 0.78rem;
      opacity: 0.78;
    }

    .footer-links a.ops-link:hover {
      color: var(--text);
      opacity: 1;
    }

    @media (max-width: 1024px) {
      .menu-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    @media (max-width: 680px) {
      .navbar-inner {
        padding: 12px 16px;
      }
      .address-pill {
        order: 3;
        width: 100%;
        max-width: 100%;
        justify-content: center;
        white-space: normal;
        text-align: center;
        font-size: 0.78rem;
      }
      .search-wrap {
        order: 4;
        max-width: none;
        width: 100%;
        margin-left: 0;
      }
      .container {
        padding: 20px 16px 40px;
      }
      .order-banner {
        padding: 14px 14px;
        gap: 12px;
      }
      .order-main {
        flex: 1 1 100%;
        align-items: flex-start;
        gap: 12px;
      }
      .order-thumb {
        width: 46px;
        height: 46px;
      }
      .order-progress {
        flex-wrap: wrap;
        gap: 6px;
        font-size: 0.72rem;
      }
      .stage-line {
        min-width: 10px;
      }
      .help-btn {
        width: 100%;
        justify-content: center;
      }
      .chat-header,
      .order-context-bar,
      .chat-thread,
      .chat-controls {
        padding-left: 14px;
        padding-right: 14px;
      }
      .chip-btn {
        text-align: left;
        white-space: normal;
      }
      .menu-grid {
        grid-template-columns: 1fr;
      }
      .msg-row {
        max-width: 92%;
      }
      .footer-inner {
        padding: 18px 16px;
      }
    }
  </style>
</head>
<body>
  <header class="navbar">
    <div class="navbar-inner">
      <a href="/" class="brand" aria-label="BiteRoute home">
        <span class="brand-mark" aria-hidden="true">
          <svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M4 13h16" />
            <path d="M6 13a6 6 0 0 0 12 0" />
            <path d="M8.5 9c0-1.8 1.3-1.8 1.3-3.6" />
            <path d="M13 9c0-1.8 1.3-1.8 1.3-3.6" />
          </svg>
        </span>
        <span>BiteRoute</span>
      </a>

      <div class="address-pill" title="Current delivery destination">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z" />
          <circle cx="12" cy="10" r="3" />
        </svg>
        <span><strong>14 Victoria Island Way</strong> &middot; 20&ndash;30 min</span>
      </div>

      <div class="search-wrap">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="11" cy="11" r="8" />
          <path d="m21 21-4.3-4.3" />
        </svg>
        <input id="menuSearchInput" class="search-input" type="search" placeholder="Search shawarma, jollof, wings, zobo..." aria-label="Search menu items" />
      </div>

      <button id="cartBadge" class="cart-btn" type="button" aria-label="Shopping cart">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4Z" />
          <path d="M3 6h18" />
          <path d="M16 10a4 4 0 0 1-8 0" />
        </svg>
        <span>Cart</span>
        <span id="cartCount" class="cart-count">2</span>
      </button>
    </div>
  </header>

  <main class="container">
    <!-- Active Order Banner -->
    <section class="order-banner" aria-label="Active delivery order">
      <div class="order-main">
        <img class="order-thumb" src="/images/shawarma.jpg" alt="Order #4821 Smokehouse Shawarma" />
        <div class="order-info">
          <div class="order-headline">
            <span class="live-dot" aria-hidden="true"></span>
            <span>Order #4821 &middot; Smokehouse Shawarma &amp; Meat Pie Combo &middot; On the way (14 min)</span>
          </div>
          <div class="order-progress" aria-label="Delivery progress: on the way">
            <span class="stage"><span class="stage-dot"></span>Confirmed</span>
            <span class="stage-line"></span>
            <span class="stage"><span class="stage-dot"></span>Preparing</span>
            <span class="stage-line"></span>
            <span class="stage active"><span class="stage-dot"></span>On the way</span>
          </div>
        </div>
      </div>
      <button id="needHelpBtn" class="help-btn" type="button">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
        </svg>
        <span>Need Help?</span>
      </button>
    </section>

    <!-- Menu Grid -->
    <section aria-labelledby="menuHeading">
      <div class="section-head">
        <div>
          <h1 id="menuHeading" class="section-title">Popular near Victoria Island</h1>
          <p class="section-sub">Chef-made grill wraps, smoky bowls, and chilled house drinks delivered warm.</p>
        </div>
        <span id="menuCountPill" class="menu-meta-pill">6 items available</span>
      </div>

      <div id="menuGrid" class="menu-grid">
        <article class="food-card" data-search="smokehouse beef shawarma charred beef garlic crema flatbread wrap grill popular">
          <div class="food-art">
            <img class="food-img" src="/images/shawarma.jpg" alt="Smokehouse Beef Shawarma wrap" loading="eager" />
            <span class="food-tag">Bestseller</span>
            <span class="food-time">15&ndash;20 min</span>
          </div>
          <div class="food-body">
            <div class="food-title-row">
              <h2 class="food-title">Smokehouse Beef Shawarma</h2>
              <span class="rating-pill"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>4.9</span>
            </div>
            <p class="food-desc">Charred beef, garlic crema, warm flatbread, pickled cabbage, and smoky pepper drizzle.</p>
            <div class="food-foot">
              <span class="food-price">$8.50</span>
              <button class="add-btn" type="button">+ Add</button>
            </div>
          </div>
        </article>

        <article class="food-card" data-search="flaky spiced meat pie duo golden butter pastry savory minced beef bakery combo">
          <div class="food-art">
            <img class="food-img" src="/images/meatpie.jpg" alt="Flaky Spiced Meat Pie Duo" loading="eager" />
            <span class="food-tag">Combo Pick</span>
            <span class="food-time">10&ndash;15 min</span>
          </div>
          <div class="food-body">
            <div class="food-title-row">
              <h2 class="food-title">Flaky Spiced Meat Pie Duo</h2>
              <span class="rating-pill"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>4.8</span>
            </div>
            <p class="food-desc">Golden butter pastry stuffed with savory minced beef, diced potato, thyme, and black pepper.</p>
            <div class="food-foot">
              <span class="food-price">$5.00</span>
              <button class="add-btn" type="button">+ Add</button>
            </div>
          </div>
        </article>

        <article class="food-card" data-search="smoky party jollof suya bowl firewood rice spiced beef plantain nigerian">
          <div class="food-art">
            <img class="food-img" src="/images/jollof.jpg" alt="Smoky Party Jollof and Suya Bowl with fried plantain" loading="eager" />
            <span class="food-tag">House Signature</span>
            <span class="food-time">20&ndash;25 min</span>
          </div>
          <div class="food-body">
            <div class="food-title-row">
              <h2 class="food-title">Smoky Party Jollof &amp; Suya Bowl</h2>
              <span class="rating-pill"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>4.9</span>
            </div>
            <p class="food-desc">Firewood jollof rice, spiced beef suya skewers, caramelized sweet plantain, and red onion.</p>
            <div class="food-foot">
              <span class="food-price">$12.90</span>
              <button class="add-btn" type="button">+ Add</button>
            </div>
          </div>
        </article>

        <article class="food-card" data-search="crispy suya chicken wings 8pc yaji dry rub herb yogurt dip spicy starter">
          <div class="food-art">
            <img class="food-img" src="/images/wings.jpg" alt="Crispy Suya Chicken Wings with dipping sauce" loading="eager" />
            <span class="food-tag">Fiery Crunch</span>
            <span class="food-time">18&ndash;25 min</span>
          </div>
          <div class="food-body">
            <div class="food-title-row">
              <h2 class="food-title">Crispy Suya Chicken Wings (8pc)</h2>
              <span class="rating-pill"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>4.7</span>
            </div>
            <p class="food-desc">Yaji dry-rubbed wings roasted crisp, paired with cool herb yogurt dip and lime wedges.</p>
            <div class="food-foot">
              <span class="food-price">$10.50</span>
              <button class="add-btn" type="button">+ Add</button>
            </div>
          </div>
        </article>

        <article class="food-card" data-search="grilled tilapia herb rice spice glazed fish cilantro lime slaw healthy seafood">
          <div class="food-art">
            <img class="food-img" src="/images/tilapia.jpg" alt="Grilled Tilapia and Herb Rice with lemon and greens" loading="eager" />
            <span class="food-tag">Fresh Grill</span>
            <span class="food-time">25&ndash;35 min</span>
          </div>
          <div class="food-body">
            <div class="food-title-row">
              <h2 class="food-title">Grilled Tilapia &amp; Herb Rice</h2>
              <span class="rating-pill"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>4.8</span>
            </div>
            <p class="food-desc">Spice-glazed tilapia fillet over fresh greens, sweet charred corn, cilantro lime rice, and slaw.</p>
            <div class="food-foot">
              <span class="food-price">$15.40</span>
              <button class="add-btn" type="button">+ Add</button>
            </div>
          </div>
        </article>

        <article class="food-card" data-search="chilled hibiscus zobo ginger drink pineapple mint iced beverage refresher">
          <div class="food-art">
            <img class="food-img" src="/images/zobo.jpg" alt="Chilled Hibiscus Zobo and Ginger iced drinks with fresh mint" loading="eager" />
            <span class="food-tag">House Chilled</span>
            <span class="food-time">10&ndash;15 min</span>
          </div>
          <div class="food-body">
            <div class="food-title-row">
              <h2 class="food-title">Chilled Hibiscus Zobo &amp; Ginger</h2>
              <span class="rating-pill"><svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="m12 2 3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z"/></svg>4.9</span>
            </div>
            <p class="food-desc">Slow-steeped spiced hibiscus infusion with sweet pineapple, crushed ginger, and fresh mint.</p>
            <div class="food-foot">
              <span class="food-price">$3.75</span>
              <button class="add-btn" type="button">+ Add</button>
            </div>
          </div>
        </article>

        <div id="emptySearch" class="empty-search">
          No dishes matched your search. Try <strong>shawarma</strong>, <strong>jollof</strong>, <strong>wings</strong>, or <strong>zobo</strong>.
        </div>
      </div>
    </section>

    <!-- Consumer Support Chat -->
    <section id="supportSection" class="support-wrap" aria-label="Order #4821 Live Support">
      <div class="section-head">
        <div>
          <h2 class="section-title">Order #4821 Live Support</h2>
          <p class="section-sub">Need an update on your delivery or want to message your courier? Chat with us below.</p>
        </div>
      </div>

      <div id="supportCard" class="chat-card">
        <div class="chat-header">
          <div class="chat-title-wrap">
            <div class="support-avatar" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
              </svg>
            </div>
            <div>
              <h3 class="chat-title">BiteRoute Support</h3>
              <p class="chat-subtitle">Order #4821 &middot; Typically replies in seconds</p>
            </div>
          </div>
          <span class="online-badge"><span class="online-badge-dot" aria-hidden="true"></span>ONLINE</span>
        </div>

        <div class="order-context-bar">
          <span class="order-context-left">
            <span class="context-mini-dot" aria-hidden="true"></span>
            Order #4821 &middot; 2 items &middot; Est. 14 min
          </span>
          <span>Courier: Tunde A.</span>
        </div>

        <div id="chatThread" class="chat-thread" aria-live="polite">
          <div class="msg-row assistant">
            <span class="msg-meta">BiteRoute Support</span>
            <div class="msg-bubble">Hi! I&rsquo;m tracking your Smokehouse Shawarma &amp; Meat Pie Combo (Order #4821, arriving in ~14 min). How can I help with your delivery?</div>
          </div>
        </div>

        <div class="chat-controls">
          <div class="chips-label">Common questions</div>
          <div class="quick-chips">
            <button class="chip-btn" type="button" data-message="Where is my order #4821?">Where is my order #4821?</button>
            <button class="chip-btn" type="button" data-message="Can you ask the courier to call when he arrives?">Can you ask the courier to call when he arrives?</button>
          </div>
          <form id="chatForm" class="composer">
            <input id="messageInput" class="composer-input" type="text" placeholder="Ask about Order #4821..." autocomplete="off" aria-label="Support message" />
            <button id="sendBtn" class="send-btn" type="submit">Send</button>
          </form>
        </div>
      </div>
    </section>
  </main>

  <footer class="footer">
    <div class="footer-inner">
      <span>&copy; 2026 BiteRoute &middot; Victoria Island, Lagos</span>
      <nav class="footer-links" aria-label="Footer navigation">
        <a href="#supportSection">Help Center</a>
        <span>&middot;</span>
        <a href="#supportSection">Safety</a>
        <span>&middot;</span>
        <a href="#menuHeading">Privacy</a>
        <span>&middot;</span>
        <a href="/admin" target="_blank" rel="noopener noreferrer" class="ops-link">Operator Console &rarr;</a>
      </nav>
    </div>
  </footer>

  <script>
    (function () {
      const searchInput = document.getElementById("menuSearchInput");
      const menuCards = Array.from(document.querySelectorAll(".food-card"));
      const emptySearch = document.getElementById("emptySearch");
      const menuCountPill = document.getElementById("menuCountPill");
      const cartCountEl = document.getElementById("cartCount");
      const needHelpBtn = document.getElementById("needHelpBtn");
      const supportSection = document.getElementById("supportSection");
      const supportCard = document.getElementById("supportCard");

      const chatThread = document.getElementById("chatThread");
      const chatForm = document.getElementById("chatForm");
      const messageInput = document.getElementById("messageInput");
      const sendBtn = document.getElementById("sendBtn");
      const quickChipBtns = Array.from(document.querySelectorAll(".chip-btn"));

      let cartCount = 2;
      let busy = false;

      function filterMenu() {
        const q = searchInput.value.trim().toLowerCase();
        let visible = 0;
        for (const card of menuCards) {
          const hay = (card.getAttribute("data-search") || "") + " " + (card.textContent || "");
          const match = !q || hay.toLowerCase().indexOf(q) !== -1;
          card.classList.toggle("hidden", !match);
          if (match) visible += 1;
        }
        emptySearch.classList.toggle("visible", visible === 0);
        menuCountPill.textContent = visible + (visible === 1 ? " item available" : " items available");
      }
      searchInput.addEventListener("input", filterMenu);

      const addBtns = Array.from(document.querySelectorAll(".add-btn"));
      for (const btn of addBtns) {
        btn.addEventListener("click", function () {
          cartCount += 1;
          cartCountEl.textContent = String(cartCount);
          cartCountEl.classList.remove("bump");
          void cartCountEl.offsetWidth;
          cartCountEl.classList.add("bump");
          btn.textContent = "Added \\u2713";
          btn.classList.add("added");
          setTimeout(function () {
            btn.textContent = "+ Add";
            btn.classList.remove("added");
          }, 1100);
        });
      }

      needHelpBtn.addEventListener("click", function () {
        supportSection.scrollIntoView({ behavior: "smooth", block: "start" });
        supportCard.classList.add("highlight");
        setTimeout(function () {
          messageInput.focus();
        }, 280);
        setTimeout(function () {
          supportCard.classList.remove("highlight");
        }, 1600);
      });

      function appendMessage(kind, metaText, bodyText) {
        const row = document.createElement("div");
        row.className = "msg-row " + kind;
        const meta = document.createElement("span");
        meta.className = "msg-meta";
        meta.textContent = metaText;
        const bubble = document.createElement("div");
        bubble.className = "msg-bubble";
        bubble.textContent = bodyText;
        row.appendChild(meta);
        row.appendChild(bubble);
        chatThread.appendChild(row);
        chatThread.scrollTop = chatThread.scrollHeight;
        return row;
      }

      function setBusy(state) {
        busy = state;
        sendBtn.disabled = state;
        for (const chip of quickChipBtns) {
          chip.disabled = state;
        }
      }

      async function sendSupportMessage(rawMessage) {
        if (busy) return;
        const msg = rawMessage.trim();
        if (!msg) return;

        setBusy(true);
        appendMessage("user", "You", msg);
        const pendingRow = appendMessage("pending", "BiteRoute Support", "Typing a reply...");

        try {
          const res = await fetch("/api/support", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ message: msg }),
          });
          const data = await res.json();
          pendingRow.remove();

          if (res.status === 200 && data.ok && typeof data.reply === "string") {
            appendMessage("assistant", "BiteRoute Support", data.reply);
          } else if (res.status === 429) {
            appendMessage(
              "notice",
              "BiteRoute Support",
              "Our automated support assistant is temporarily paused due to high demand. Please try again in a moment."
            );
          } else if (res.status === 403) {
            appendMessage(
              "notice",
              "BiteRoute Support",
              "Sorry, we couldn't process that message. Please ask a question about your BiteRoute order #4821."
            );
          } else {
            appendMessage(
              "notice",
              "BiteRoute Support",
              "We're having trouble connecting right now. Please try again shortly."
            );
          }
        } catch (_err) {
          pendingRow.remove();
          appendMessage(
            "notice",
            "BiteRoute Support",
            "We're having trouble connecting right now. Please try again shortly."
          );
        } finally {
          setBusy(false);
        }
      }

      chatForm.addEventListener("submit", function (event) {
        event.preventDefault();
        const msg = messageInput.value;
        if (!msg.trim()) {
          messageInput.focus();
          return;
        }
        messageInput.value = "";
        sendSupportMessage(msg);
      });

      for (const chip of quickChipBtns) {
        chip.addEventListener("click", function () {
          const text = chip.getAttribute("data-message") || "";
          messageInput.value = "";
          sendSupportMessage(text);
        });
      }
    })();
  </script>
</body>
</html>
`;

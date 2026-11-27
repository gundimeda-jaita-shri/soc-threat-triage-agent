from typing import Dict


THEME_PALETTES: Dict[str, Dict[str, str]] = {
    "Dark": {
        "bg_primary": "#0F172A",
        "bg_secondary": "#1E293B",
        "bg_tertiary": "#334155",
        "border": "#334155",
        "text_primary": "#F8FAFC",
        "text_secondary": "#94A3B8",
        "accent": "#38BDF8",
        "badge_high_bg": "#450A0A",
        "badge_high_text": "#FCA5A5",
        "badge_high_border": "#991B1B",
        "badge_med_bg": "#451A03",
        "badge_med_text": "#FCD34D",
        "badge_med_border": "#92400E",
        "badge_low_bg": "#064E3B",
        "badge_low_text": "#6EE7B7",
        "badge_low_border": "#065F46",
    },
    "Light": {
        "bg_primary": "#F8FAFC",
        "bg_secondary": "#FFFFFF",
        "bg_tertiary": "#F1F5F9",
        "border": "#CBD5E1",
        "text_primary": "#0F172A",
        "text_secondary": "#475569",
        "accent": "#0284C7",
        "badge_high_bg": "#FEF2F2",
        "badge_high_text": "#991B1B",
        "badge_high_border": "#FCA5A5",
        "badge_med_bg": "#FFFBEB",
        "badge_med_text": "#92400E",
        "badge_med_border": "#FCD34D",
        "badge_low_bg": "#ECFDF5",
        "badge_low_text": "#065F46",
        "badge_low_border": "#6EE7B7",
    },
}


def get_custom_css(theme_mode: str = "Dark") -> str:
    p = THEME_PALETTES.get(theme_mode, THEME_PALETTES["Dark"])
    return f"""
    <style>
        .stApp {{
            background-color: {p["bg_primary"]};
            color: {p["text_primary"]};
        }}
        .soc-header-card {{
            background-color: {p["bg_secondary"]};
            border: 1px solid {p["border"]};
            border-top: 4px solid {p["accent"]};
            border-radius: 4px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.25rem;
        }}
        .soc-classification-bar {{
            font-size: 0.72rem;
            font-weight: 700;
            letter-spacing: 0.1em;
            color: {p["accent"]};
            margin-bottom: 0.35rem;
        }}
        .soc-main-title {{
            font-size: 1.65rem;
            font-weight: 700;
            color: {p["text_primary"]};
            margin: 0 0 0.25rem 0;
            padding: 0;
        }}
        .soc-subtitle {{
            font-size: 0.92rem;
            color: {p["text_secondary"]};
            margin: 0;
        }}
        .soc-kpi-card {{
            background-color: {p["bg_secondary"]};
            border: 1px solid {p["border"]};
            border-radius: 4px;
            padding: 0.95rem 1rem;
            height: 100%;
        }}
        .soc-kpi-label {{
            font-size: 0.7rem;
            font-weight: 700;
            letter-spacing: 0.06em;
            color: {p["text_secondary"]};
            margin-bottom: 0.35rem;
        }}
        .soc-kpi-value {{
            font-size: 1.15rem;
            font-weight: 700;
            color: {p["text_primary"]};
            margin-bottom: 0.25rem;
        }}
        .soc-kpi-meta {{
            font-size: 0.76rem;
            color: {p["text_secondary"]};
        }}
        .soc-badge {{
            display: inline-block;
            padding: 0.15rem 0.55rem;
            font-size: 0.78rem;
            font-weight: 700;
            letter-spacing: 0.05em;
            border-radius: 3px;
        }}
        .badge-high {{
            background-color: {p["badge_high_bg"]};
            color: {p["badge_high_text"]};
            border: 1px solid {p["badge_high_border"]};
        }}
        .badge-medium {{
            background-color: {p["badge_med_bg"]};
            color: {p["badge_med_text"]};
            border: 1px solid {p["badge_med_border"]};
        }}
        .badge-low {{
            background-color: {p["badge_low_bg"]};
            color: {p["badge_low_text"]};
            border: 1px solid {p["badge_low_border"]};
        }}
        .soc-panel {{
            background-color: {p["bg_secondary"]};
            border: 1px solid {p["border"]};
            border-left: 3px solid {p["accent"]};
            border-radius: 4px;
            padding: 1rem 1.25rem;
            margin-bottom: 1rem;
        }}
        .soc-panel-meta {{
            font-size: 0.74rem;
            font-weight: 600;
            letter-spacing: 0.04em;
            color: {p["text_secondary"]};
            margin-bottom: 0.6rem;
        }}
        .soc-body-text {{
            font-size: 0.94rem;
            line-height: 1.55;
            color: {p["text_primary"]};
            margin: 0 0 0.5rem 0;
        }}
    </style>
    """
LIGHT_THEME = {
    "bg_primary": "#F4F6F9",
    "bg_secondary": "#FFFFFF",
    "bg_sidebar": "#E9EEF4",
    "text_primary": "#1B2430",
    "text_secondary": "#4A5568",
    "accent_primary": "#1E3A5F",
    "accent_hover": "#152944",
    "border_color": "#CBD5E1",
    "severity_low": "#2E6F40",
    "severity_med": "#B45309",
    "severity_high": "#991B1B",
}

DARK_THEME = {
    "bg_primary": "#0F172A",
    "bg_secondary": "#1E293B",
    "bg_sidebar": "#162032",
    "text_primary": "#F1F5F9",
    "text_secondary": "#94A3B8",
    "accent_primary": "#3B82F6",
    "accent_hover": "#2563EB",
    "border_color": "#334155",
    "severity_low": "#4ADE80",
    "severity_med": "#FBBF24",
    "severity_high": "#F87171",
}


def get_theme_css(mode: str) -> str:
    palette = DARK_THEME if mode == "Dark" else LIGHT_THEME
    return f"""
    <style>
        .stApp {{
            background-color: {palette['bg_primary']};
            color: {palette['text_primary']};
            font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
        }}
        section[data-testid="stSidebar"] {{
            background-color: {palette['bg_sidebar']};
            border-right: 1px solid {palette['border_color']};
        }}
        .gov-header {{
            background-color: {palette['bg_secondary']};
            border-left: 5px solid {palette['accent_primary']};
            border-top: 1px solid {palette['border_color']};
            border-right: 1px solid {palette['border_color']};
            border-bottom: 1px solid {palette['border_color']};
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.5rem;
        }}
        .gov-title {{
            font-size: 1.45rem;
            font-weight: 700;
            color: {palette['text_primary']};
            margin: 0;
            letter-spacing: 0.3px;
        }}
        .gov-subtitle {{
            font-size: 0.9rem;
            color: {palette['text_secondary']};
            margin-top: 0.25rem;
        }}
        .report-card {{
            background-color: {palette['bg_secondary']};
            border: 1px solid {palette['border_color']};
            padding: 1.2rem;
            border-radius: 3px;
            margin-bottom: 1rem;
        }}
        .stButton > button {{
            background-color: {palette['accent_primary']};
            color: #FFFFFF;
            border: none;
            border-radius: 2px;
            font-weight: 600;
            padding: 0.5rem 1.25rem;
        }}
        .stButton > button:hover {{
            background-color: {palette['accent_hover']};
            color: #FFFFFF;
        }}
    </style>
    """
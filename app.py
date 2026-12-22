# Entry point utama RSA Secure Message (Streamlit) dengan tema dark navy.
# Alur aplikasi dipisah ke folder modules/ agar tiap bagian mudah dibaca dan dirawat.

import html
import streamlit as st

from modules.user_manager import (
    UserDataError,
    get_active_user,
    get_other_users,
    init_active_user,
    load_users,
    set_active_user,
)
from modules.key_generator import RSA_KEY_SIZE, generate_rsa_key_pair
from modules.key_manager import (
    InvalidKeyFormatError,
    InvalidPasswordError,
    KeyAlreadyExistsError,
    KeyManagerError,
    KeyNotFoundError,
    MIN_PASSWORD_LENGTH,
    delete_key_pair,
    get_key_status,
    is_private_key_encrypted,
    load_private_key,
    read_public_key_pem,
    save_key_pair,
    validate_password_input,
)
from modules.encryption import (
    ALGORITHM_NAME,
    EncryptionError,
    encrypt_message_for_user,
)
from modules.decryption import (
    DecryptionError,
    MessageIntegrityError,
    decrypt_message_for_user,
)
from modules.message_manager import (
    MessageAccessError,
    MessageNotFoundError,
    MessageStorageError,
    MessageValidationError,
    STATUS_READ,
    get_inbox_messages,
    get_message_for_receiver,
    get_message_history,
    get_message_stats,
    mark_message_as_read,
    save_message,
)

# Palet warna dark navy dan daftar 6 halaman utama sidebar
COLORS = {
    "bg_main": "#080F1F",
    "bg_sidebar": "#0B1428",
    "bg_card": "#111E35",
    "bg_surface": "#192944",
    "border": "#263751",
    "primary": "#3B82F6",
    "button": "#2563EB",
    "cyan": "#22D3EE",
    "text_main": "#F1F5F9",
    "text_muted": "#94A3B8",
    "success": "#22C55E",
    "danger": "#EF4444",
}

PAGES = [
    ("dashboard", "Dashboard", "Ringkasan aktivitas dan status sistem"),
    ("users", "Pengguna", "Kelola dan pilih pengguna aktif"),
    ("keys", "Manajemen Kunci", "Pembuatan dan status pasangan kunci RSA-2048"),
    ("send", "Kirim Pesan", "Enkripsi pesan menggunakan skema hybrid"),
    ("inbox", "Kotak Masuk", "Lihat dan dekripsi pesan yang diterima"),
    ("history", "Riwayat Pesan", "Catatan metadata aktivitas pengiriman pesan"),
]

# Kamus lookup judul dan deskripsi halaman berdasarkan ID menu
PAGE_MAP = {page_id: (label, desc) for page_id, label, desc in PAGES}

# Kumpulan ikon SVG inline supaya tampilan tetap konsisten tanpa file gambar tambahan
ICONS = {
    "shield": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01'
        'C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0'
        'C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>'
    ),
    "users": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/>'
        '<circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/>'
        '<path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>'
    ),
    "key": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/>'
        '<path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>'
    ),
    "send": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635'
        'l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z"/>'
        '<path d="m21.854 2.147-10.94 10.939"/></svg>'
    ),
    "inbox": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/>'
        '<path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89'
        'A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg>'
    ),
    "lock": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/>'
        '<path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>'
    ),
    "history": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/>'
        '<path d="M3 3v5h5"/><path d="M12 7v5l4 2"/></svg>'
    ),
    "info": (
        '<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" '
        'fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
        'stroke-linejoin="round"><circle cx="12" cy="12" r="10"/>'
        '<path d="M12 16v-4"/><path d="M12 8h.01"/></svg>'
    ),
}


# Pengaturan layout dasar Streamlit dan styling CSS tema dark navy
def configure_page() -> None:
    # Set judul tab browser dan lebar layar penuh
    st.set_page_config(
        page_title="RSA Secure Message",
        layout="wide",
        initial_sidebar_state="expanded",
    )


def inject_custom_css() -> None:
    # Suntikkan CSS kustom untuk menimpa tema bawaan Streamlit ke palet dark navy
    st.markdown(
        f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

:root {{
    --bg-main: {COLORS['bg_main']};
    --bg-sidebar: {COLORS['bg_sidebar']};
    --bg-card: {COLORS['bg_card']};
    --bg-surface: {COLORS['bg_surface']};
    --border: {COLORS['border']};
    --primary: {COLORS['primary']};
    --button: {COLORS['button']};
    --cyan: {COLORS['cyan']};
    --text-main: {COLORS['text_main']};
    --text-muted: {COLORS['text_muted']};
    --success: {COLORS['success']};
    --danger: {COLORS['danger']};
}}

html, body, [class*="css"] {{
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    color: var(--text-main);
}}

/* Latar belakang utama */
.stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {{
    background-color: var(--bg-main);
    color: var(--text-main);
}}

[data-testid="stHeader"] {{
    background-color: rgba(8, 15, 31, 0.92);
    border-bottom: 1px solid rgba(38, 55, 81, 0.55);
}}

.block-container,
[data-testid="stMainBlockContainer"] {{
    padding-top: 4.1rem !important;
    padding-bottom: 2.5rem !important;
    max-width: 1220px;
}}

/* Sidebar kiri lebih gelap */
[data-testid="stSidebar"] {{
    background-color: var(--bg-sidebar);
    border-right: 1px solid var(--border);
}}

[data-testid="stSidebar"] > div:first-child {{
    padding-top: 0.9rem;
}}

[data-testid="stSidebar"] [data-testid="stVerticalBlock"] {{
    gap: 0.42rem;
}}

/* Tombol navigasi sidebar */
[data-testid="stSidebar"] .stButton > button,
[data-testid="stSidebar"] [data-testid="stBaseButton-primary"],
[data-testid="stSidebar"] [data-testid="stBaseButton-secondary"] {{
    background-color: transparent;
    color: var(--text-muted);
    border: 1px solid transparent;
    border-radius: 9px;
    padding: 0.45rem 0.85rem;
    min-height: 2.35rem;
    width: 100% !important;
    display: flex !important;
    align-items: center !important;
    justify-content: flex-start !important;
    text-align: left !important;
    font-weight: 500;
    font-size: 0.9rem;
    transition: all 0.16s ease;
}}

[data-testid="stSidebar"] .stButton > button > div,
[data-testid="stSidebar"] .stButton > button [data-testid="stMarkdownContainer"],
[data-testid="stSidebar"] [data-testid="stBaseButton-primary"] > div,
[data-testid="stSidebar"] [data-testid="stBaseButton-secondary"] > div {{
    width: 100% !important;
    display: flex !important;
    justify-content: flex-start !important;
    text-align: left !important;
}}

[data-testid="stSidebar"] .stButton > button p {{
    width: 100% !important;
    text-align: left !important;
    margin: 0 !important;
}}

[data-testid="stSidebar"] .stButton > button:hover {{
    background-color: var(--bg-card);
    color: var(--text-main);
    border-color: var(--border);
}}

[data-testid="stSidebar"] .stButton > button[kind="primary"],
[data-testid="stSidebar"] [data-testid="stBaseButton-primary"] {{
    background-color: rgba(59, 130, 246, 0.16) !important;
    color: var(--text-main) !important;
    border: 1px solid rgba(59, 130, 246, 0.48) !important;
    font-weight: 600 !important;
}}

[data-testid="stSidebar"] .stButton > button[kind="primary"]:hover,
[data-testid="stSidebar"] [data-testid="stBaseButton-primary"]:hover {{
    background-color: rgba(59, 130, 246, 0.24) !important;
    border-color: var(--primary) !important;
}}

/* Tombol area konten utama */
.stMain .stButton > button,
.stMain .stDownloadButton > button,
.stMain .stFormSubmitButton > button {{
    border-radius: 10px;
    font-weight: 600;
    font-size: 0.88rem;
    padding: 0.56rem 1rem;
    border: 1px solid var(--border);
    background-color: var(--bg-surface);
    color: var(--text-main);
    transition: all 0.16s ease;
}}

.stMain .stButton > button:hover,
.stMain .stDownloadButton > button:hover,
.stMain .stFormSubmitButton > button:hover {{
    border-color: var(--primary);
    background-color: #1E3354;
    color: var(--text-main);
}}

.stMain .stButton > button[kind="primary"],
.stMain .stButton > button[data-testid="stBaseButton-primary"],
.stMain .stFormSubmitButton > button[kind="primary"],
.stMain .stFormSubmitButton > button[data-testid="stBaseButton-primaryFormSubmit"] {{
    background-color: var(--button) !important;
    border-color: var(--primary) !important;
    color: #FFFFFF !important;
}}

.stMain .stButton > button[kind="primary"]:hover,
.stMain .stButton > button[data-testid="stBaseButton-primary"]:hover,
.stMain .stFormSubmitButton > button[kind="primary"]:hover,
.stMain .stFormSubmitButton > button[data-testid="stBaseButton-primaryFormSubmit"]:hover {{
    background-color: var(--primary) !important;
    border-color: #60A5FA !important;
}}

.stMain .stButton > button:disabled,
.stMain .stFormSubmitButton > button:disabled {{
    background-color: #122038;
    border-color: #20304A;
    color: #64748B;
    cursor: not-allowed;
}}

/* Input & surface */
.stTextArea textarea,
.stTextInput input,
[data-baseweb="select"] > div {{
    background-color: var(--bg-surface) !important;
    border: 1px solid var(--border) !important;
    border-radius: 10px !important;
    color: var(--text-main) !important;
}}

.stTextArea textarea::placeholder,
.stTextInput input::placeholder {{
    color: #64748B !important;
}}

/* Expander gelap */
[data-testid="stExpander"] {{
    background-color: var(--bg-card);
    border: 1px solid var(--border) !important;
    border-radius: 12px !important;
    overflow: hidden;
}}

/* Kartu container native Streamlit */
[data-testid="stMain"] [data-testid="stVerticalBlockBorderWrapper"],
[data-testid="stMain"] [data-testid="stVerticalBlock"][data-border="true"],
[data-testid="stMain"] div.st-key-container {{
    background-color: var(--bg-card) !important;
    border: 1px solid var(--border) !important;
    border-radius: 14px !important;
    padding: 1.15rem 1.25rem !important;
}}

/* Code block PEM / Ciphertext */
[data-testid="stCodeBlock"] pre,
[data-testid="stCodeBlock"] code {{
    background-color: #0A1324 !important;
    border-color: var(--border) !important;
    color: #CBD5E1 !important;
    font-size: 0.74rem !important;
    white-space: pre-wrap !important;
    word-break: break-all !important;
    overflow-x: hidden !important;
}}

[data-testid="stCodeBlock"] pre {{
    border: 1px solid var(--border) !important;
    border-radius: 10px !important;
    max-height: 280px;
}}

/* Header branding sidebar */
.brand-box {{
    display: flex;
    align-items: center;
    gap: 0.7rem;
    padding: 0.15rem 0.15rem 0.85rem 0.15rem;
    margin-bottom: 0.35rem;
    border-bottom: 1px solid var(--border);
}}

.brand-icon {{
    width: 40px;
    height: 40px;
    border-radius: 10px;
    background: linear-gradient(135deg, rgba(37, 99, 235, 0.28), rgba(34, 211, 238, 0.18));
    border: 1px solid rgba(59, 130, 246, 0.45);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--cyan);
    flex-shrink: 0;
}}

.brand-title {{
    font-size: 0.98rem;
    font-weight: 700;
    color: var(--text-main);
    line-height: 1.2;
}}

.brand-subtitle {{
    font-size: 0.73rem;
    color: var(--text-muted);
    margin-top: 0.12rem;
    letter-spacing: 0.02em;
}}

.sidebar-section-label {{
    display: block;
    font-size: 0.68rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #64748B;
    margin: 0.55rem 0 0.75rem 0.25rem;
    line-height: 1.4;
}}

.active-user-box {{
    background-color: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 0.75rem 0.8rem;
    margin-top: 0.9rem;
}}

.active-user-row {{
    display: flex;
    align-items: center;
    gap: 0.7rem;
}}

.avatar-circle {{
    width: 36px;
    height: 36px;
    border-radius: 50%;
    background-color: rgba(59, 130, 246, 0.2);
    border: 1px solid rgba(59, 130, 246, 0.45);
    color: var(--cyan);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 700;
    font-size: 0.92rem;
    flex-shrink: 0;
}}

.avatar-lg {{
    width: 48px;
    height: 48px;
    font-size: 1.15rem;
}}

.active-user-label {{
    font-size: 0.69rem;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--text-muted);
}}

.active-user-name {{
    font-size: 0.94rem;
    font-weight: 600;
    color: var(--text-main);
    margin-top: 0.05rem;
}}

.active-user-meta {{
    font-size: 0.76rem;
    color: var(--text-muted);
    margin-top: 0.55rem;
    padding-top: 0.5rem;
    border-top: 1px solid rgba(38, 55, 81, 0.75);
}}

/* Header halaman */
.page-header {{
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 1rem;
    margin-bottom: 1.5rem;
    padding-bottom: 1rem;
    border-bottom: 1px solid var(--border);
}}

.page-title {{
    font-size: 1.65rem;
    font-weight: 700;
    color: var(--text-main);
    margin: 0;
    line-height: 1.25;
}}

.page-desc {{
    font-size: 0.92rem;
    color: var(--text-muted);
    margin: 0.35rem 0 0 0;
}}

/* Badge */
.badge {{
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    padding: 0.25rem 0.65rem;
    border-radius: 999px;
    font-size: 0.75rem;
    font-weight: 600;
    letter-spacing: 0.01em;
    white-space: nowrap;
}}

.badge-info {{
    background-color: rgba(59, 130, 246, 0.14);
    color: #93C5FD;
    border: 1px solid rgba(59, 130, 246, 0.35);
}}

.badge-cyan {{
    background-color: rgba(34, 211, 238, 0.12);
    color: var(--cyan);
    border: 1px solid rgba(34, 211, 238, 0.32);
}}

.badge-success {{
    background-color: rgba(34, 197, 94, 0.14);
    color: #4ADE80;
    border: 1px solid rgba(34, 197, 94, 0.35);
}}

.badge-danger {{
    background-color: rgba(239, 68, 68, 0.14);
    color: #F87171;
    border: 1px solid rgba(239, 68, 68, 0.35);
}}

.badge-neutral {{
    background-color: rgba(148, 163, 184, 0.12);
    color: var(--text-muted);
    border: 1px solid rgba(148, 163, 184, 0.26);
}}

/* Kartu statistik & panel konten */
.stat-card {{
    background-color: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 1.15rem 1.2rem;
    height: 100%;
    transition: border-color 0.16s ease;
}}

.stat-card:hover {{
    border-color: rgba(59, 130, 246, 0.5);
}}

.stat-top {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 0.75rem;
}}

.stat-label {{
    font-size: 0.82rem;
    font-weight: 500;
    color: var(--text-muted);
}}

.stat-icon {{
    width: 36px;
    height: 36px;
    border-radius: 9px;
    display: flex;
    align-items: center;
    justify-content: center;
    background-color: var(--bg-surface);
    border: 1px solid var(--border);
    color: var(--primary);
}}

.stat-icon.cyan {{
    color: var(--cyan);
}}

.stat-icon.success {{
    color: var(--success);
}}

.stat-value {{
    font-size: 1.75rem;
    font-weight: 700;
    color: var(--text-main);
    line-height: 1.15;
}}

.stat-hint {{
    font-size: 0.76rem;
    color: #64748B;
    margin-top: 0.4rem;
}}

.panel-card {{
    background-color: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 1.25rem 1.3rem;
    margin-bottom: 1rem;
}}

.panel-title {{
    font-size: 1.02rem;
    font-weight: 600;
    color: var(--text-main);
    margin: 0 0 0.22rem 0;
    line-height: 1.35;
}}

.panel-subtitle {{
    font-size: 0.82rem;
    color: var(--text-muted);
    margin: 0 0 0.9rem 0;
    line-height: 1.45;
}}

.key-status-row {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.75rem;
    background-color: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.78rem 0.95rem;
    margin-bottom: 0.65rem;
}}

.key-status-row:last-child {{
    margin-bottom: 0;
}}

.key-status-name {{
    font-size: 0.9rem;
    font-weight: 600;
    color: var(--text-main);
}}

.key-status-detail {{
    font-size: 0.76rem;
    color: var(--text-muted);
    margin-top: 0.1rem;
}}

.empty-state {{
    background-color: var(--bg-surface);
    border: 1px dashed var(--border);
    border-radius: 12px;
    padding: 1.6rem 1.25rem;
    text-align: center;
}}

.empty-state-title {{
    font-size: 0.94rem;
    font-weight: 600;
    color: var(--text-main);
    margin-top: 0.55rem;
}}

.empty-state-desc {{
    font-size: 0.82rem;
    color: var(--text-muted);
    margin-top: 0.28rem;
    max-width: 460px;
    margin-left: auto;
    margin-right: auto;
    line-height: 1.5;
}}

.notice-box {{
    display: flex;
    align-items: flex-start;
    gap: 0.7rem;
    background-color: rgba(59, 130, 246, 0.09);
    border: 1px solid rgba(59, 130, 246, 0.3);
    border-radius: 12px;
    padding: 0.9rem 1rem;
    margin-top: 0.75rem;
    margin-bottom: 1rem;
    color: #CBD5E1;
    font-size: 0.84rem;
    line-height: 1.5;
}}

.notice-icon {{
    color: var(--cyan);
    margin-top: 0.1rem;
    flex-shrink: 0;
}}

.decrypted-box {{
    background-color: rgba(34, 197, 94, 0.08);
    border: 1px solid rgba(34, 197, 94, 0.38);
    border-radius: 12px;
    padding: 1rem 1.15rem;
    margin-top: 0.9rem;
}}

.decrypted-label {{
    font-size: 0.73rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #4ADE80;
    margin-bottom: 0.45rem;
}}

.decrypted-text {{
    font-size: 0.95rem;
    color: var(--text-main);
    line-height: 1.6;
    white-space: pre-wrap;
    word-break: break-word;
}}

.plaintext-preview {{
    background-color: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.8rem 0.95rem;
    color: var(--text-main);
    font-size: 0.88rem;
    line-height: 1.55;
    white-space: pre-wrap;
    word-break: break-word;
}}

.step-row {{
    background-color: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.75rem 0.95rem;
    margin-bottom: 0.6rem;
}}

.step-title {{
    font-size: 0.86rem;
    font-weight: 600;
    color: var(--text-main);
}}

.step-desc {{
    font-size: 0.78rem;
    color: var(--text-muted);
    margin-top: 0.18rem;
    line-height: 1.45;
}}

/* Tabel riwayat gelap */
.table-wrap {{
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 12px;
    background-color: var(--bg-surface);
}}

.cyber-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.84rem;
    text-align: left;
}}

.cyber-table th {{
    background-color: #0D182D;
    color: var(--text-muted);
    font-weight: 600;
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 0.78rem 0.95rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
}}

.cyber-table td {{
    color: var(--text-main);
    padding: 0.78rem 0.95rem;
    border-bottom: 1px solid rgba(38, 55, 81, 0.65);
    vertical-align: middle;
}}

.cyber-table tr:last-child td {{
    border-bottom: none;
}}

.cyber-table tr:hover td {{
    background-color: rgba(59, 130, 246, 0.06);
}}

.profile-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 1rem;
    margin-bottom: 1rem;
}}

.profile-identity {{
    display: flex;
    align-items: center;
    gap: 0.85rem;
}}

.profile-name {{
    font-size: 1.15rem;
    font-weight: 700;
    color: var(--text-main);
}}

.profile-id {{
    font-size: 0.79rem;
    color: var(--text-muted);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}}

.meta-grid {{
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 0.65rem;
    margin-top: 0.75rem;
}}

.meta-item {{
    background-color: var(--bg-surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.7rem 0.85rem;
}}

.meta-label {{
    font-size: 0.72rem;
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
}}

.meta-value {{
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--text-main);
    margin-top: 0.2rem;
}}

.section-label {{
    font-size: 0.85rem;
    font-weight: 600;
    color: var(--text-muted);
    margin: 1.1rem 0 0.55rem 0;
    text-transform: uppercase;
    letter-spacing: 0.05em;
}}

.mono-code {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.76rem;
    color: var(--cyan);
    background-color: var(--bg-surface);
    padding: 0.08rem 0.34rem;
    border-radius: 6px;
    border: 1px solid var(--border);
    white-space: nowrap;
}}

@media (max-width: 768px) {{
    .page-header {{
        flex-direction: column;
    }}
    .meta-grid {{
        grid-template-columns: 1fr;
    }}
    .block-container,
    [data-testid="stMainBlockContainer"] {{
        padding-top: 3.8rem !important;
    }}
}}
</style>
        """,
        unsafe_allow_html=True,
    )


# Helper untuk state sesi, navigasi, notifikasi, dan label status pesan
def init_app_state(users: list[dict[str, str]]) -> None:
    # Siapkan nilai awal session_state agar halaman tidak error saat pertama dibuka
    if "current_page" not in st.session_state:
        st.session_state["current_page"] = "dashboard"
    if "selected_inbox_msg_id" not in st.session_state:
        st.session_state["selected_inbox_msg_id"] = None
    # Counter ini dinaikkan saat kirim pesan sukses supaya form reset hanya kalau berhasil
    if "send_form_nonce" not in st.session_state:
        st.session_state["send_form_nonce"] = 0
    init_active_user(st.session_state, users)


def clear_transient_message_state() -> None:
    # Bersihkan plaintext sementara di memori sesi saat ganti akun atau kunci
    st.session_state.pop("selected_inbox_msg_id", None)
    st.session_state.pop("decrypted_cache", None)
    st.session_state.pop("last_sent_detail", None)


def navigate_to(page_id: str) -> None:
    # Pindah halaman hanya kalau ID tujuan ada di daftar menu
    if page_id in PAGE_MAP:
        st.session_state["current_page"] = page_id


def consume_flash_message() -> None:
    # Ambil dan langsung hapus notifikasi supaya hanya muncul sekali setelah rerun
    flash = st.session_state.pop("flash_message", None)
    if not flash:
        return
    level, text = flash
    if level == "success":
        st.success(text)
    elif level == "warning":
        st.warning(text)
    elif level == "error":
        st.error(text)
    else:
        st.info(text)


def user_display_name(user_id: str, users: list[dict[str, str]]) -> str:
    # Ubah ID kecil (mis. "panji") menjadi nama tampilan ("Panji")
    mapping = {u["id"]: u["name"] for u in users}
    return mapping.get(user_id.lower(), user_id.capitalize())


def status_badge_html(status: str) -> str:
    # Return badge HTML hijau untuk Read dan cyan untuk Unread
    if status.lower() == STATUS_READ:
        return '<span class="badge badge-success">Read</span>'
    return '<span class="badge badge-cyan">Unread</span>'


# Komponen UI yang dipakai berulang di beberapa halaman
def render_page_header(page_id: str, badge_text: str = "Simulasi Lokal") -> None:
    # Judul besar halaman, subjudul, dan badge kanan atas
    title, desc = PAGE_MAP[page_id]
    st.markdown(
        f"""
<div class="page-header">
<div>
<div class="page-title" role="heading" aria-level="1">{html.escape(title)}</div>
<p class="page-desc">{html.escape(desc)}</p>
</div>
<span class="badge badge-cyan">{html.escape(badge_text)}</span>
</div>
        """,
        unsafe_allow_html=True,
    )


def render_stat_card(
    label: str,
    value: str,
    hint: str,
    icon_key: str,
    icon_variant: str = "",
) -> None:
    # Kartu angka statistik di halaman Dashboard
    icon_svg = ICONS.get(icon_key, ICONS["info"])
    variant_class = f" {icon_variant}" if icon_variant else ""
    st.markdown(
        f"""
<div class="stat-card">
<div class="stat-top">
<span class="stat-label">{html.escape(label)}</span>
<div class="stat-icon{variant_class}">{icon_svg}</div>
</div>
<div class="stat-value">{html.escape(value)}</div>
<div class="stat-hint">{html.escape(hint)}</div>
</div>
        """,
        unsafe_allow_html=True,
    )


def render_notice(message: str) -> None:
    # Kotak catatan biru untuk info penggunaan atau batasan keamanan
    st.markdown(
        f"""
<div class="notice-box">
<div class="notice-icon">{ICONS['info']}</div>
<div>{message}</div>
</div>
        """,
        unsafe_allow_html=True,
    )


def render_sidebar(users: list[dict[str, str]]) -> None:
    # Render sidebar kiri berisi logo, tombol 6 menu, dan info akun yang sedang aktif
    active_user = get_active_user(st.session_state, users)
    active_name = active_user["name"]
    active_id = active_user["id"]
    key_info = get_key_status(active_id)
    pair_complete = bool(key_info["pair_complete"])
    key_status_text = "Kunci RSA tersedia" if pair_complete else "Kunci belum dibuat"

    with st.sidebar:
        st.markdown(
            f"""
<div class="brand-box">
<div class="brand-icon">{ICONS['shield']}</div>
<div>
<div class="brand-title">RSA Secure Message</div>
<div class="brand-subtitle">Hybrid Crypto Simulation</div>
</div>
</div>
<div class="sidebar-section-label">Menu Navigasi</div>
            """,
            unsafe_allow_html=True,
        )

        current_page = st.session_state["current_page"]
        for page_id, label, _ in PAGES:
            is_active = current_page == page_id
            if st.button(
                label,
                key=f"nav_{page_id}",
                type="primary" if is_active else "secondary",
                width="stretch",
            ):
                navigate_to(page_id)
                st.rerun()

        st.markdown(
            f"""
<div class="active-user-box">
<div class="active-user-row">
<div class="avatar-circle">{html.escape(active_name[0].upper())}</div>
<div>
<div class="active-user-label">Pengguna Aktif</div>
<div class="active-user-name">{html.escape(active_name)}</div>
</div>
</div>
<div class="active-user-meta">
Status kunci: <strong style="color: {'#4ADE80' if pair_complete else '#F87171'};">{html.escape(key_status_text)}</strong>
<br/>Mode: Simulasi Lokal
</div>
</div>
            """,
            unsafe_allow_html=True,
        )


# Kumpulan fungsi render untuk 6 halaman utama aplikasi
def render_dashboard(users: list[dict[str, str]]) -> None:
    # Halaman Dashboard: ringkasan akun, status kunci RSA, statistik, dan 5 pesan terakhir
    render_page_header("dashboard", "RSA-2048 + AES-256-GCM")
    consume_flash_message()

    active_user = get_active_user(st.session_state, users)
    total_users = len(users)
    # Cek keberadaan file kunci PEM masing-masing pengguna
    statuses = {user["id"]: get_key_status(user["id"]) for user in users}
    keypair_count = sum(1 for info in statuses.values() if info["pair_complete"])
    user_names_label = " & ".join(user["name"] for user in users)

    # Ambil statistik dan riwayat metadata; kalau messages.json rusak tampilkan error tanpa crash
    storage_error: str | None = None
    try:
        msg_stats = get_message_stats(active_user["id"])
        recent_history = get_message_history()[:5]
    except MessageStorageError as exc:
        storage_error = str(exc)
        msg_stats = {"total": 0, "sent": 0, "received": 0, "unread": 0}
        recent_history = []

    if storage_error:
        st.error(storage_error)

    col1, col2, col3, col4 = st.columns(4, gap="medium")
    with col1:
        render_stat_card(
            "Total Pengguna",
            str(total_users),
            f"Akun tetap: {user_names_label}",
            "users",
            "cyan",
        )
    with col2:
        render_stat_card(
            "Pasangan Kunci RSA",
            f"{keypair_count}/{total_users}",
            f"RSA-{RSA_KEY_SIZE} (PEM terenkripsi)",
            "key",
        )
    with col3:
        render_stat_card(
            "Pesan Terkirim",
            str(msg_stats["sent"]),
            f"Dari akun aktif ({active_user['name']})",
            "send",
            "cyan",
        )
    with col4:
        render_stat_card(
            "Pesan Diterima",
            str(msg_stats["received"]),
            f"{msg_stats['unread']} belum dibaca · Total arsip: {msg_stats['total']}",
            "inbox",
            "success",
        )

    st.markdown('<div class="section-label">Akses Cepat</div>', unsafe_allow_html=True)
    qa1, qa2, qa3, qa4 = st.columns(4, gap="small")
    with qa1:
        if st.button("Kelola Pengguna", key="qa_users", width="stretch"):
            navigate_to("users")
            st.rerun()
    with qa2:
        if st.button("Manajemen Kunci", key="qa_keys", width="stretch"):
            navigate_to("keys")
            st.rerun()
    with qa3:
        if st.button("Kirim Pesan", key="qa_send", type="primary", width="stretch"):
            navigate_to("send")
            st.rerun()
    with qa4:
        if st.button("Buka Kotak Masuk", key="qa_inbox", width="stretch"):
            navigate_to("inbox")
            st.rerun()

    st.write("")
    left_col, right_col = st.columns([1.05, 1.35], gap="large")

    with left_col:
        rows_html = ""
        for user in users:
            info = statuses[user["id"]]
            if info["pair_complete"]:
                badge = '<span class="badge badge-success">Lengkap</span>'
                created = info["created_at"] or "-"
                detail = f"Dibuat: {html.escape(str(created))}"
            elif info["public_exists"] or info["private_exists"]:
                badge = '<span class="badge badge-danger">Tidak Lengkap</span>'
                detail = "Salah satu file kunci hilang"
            else:
                badge = '<span class="badge badge-danger">Belum Dibuat</span>'
                detail = "Buat pasangan kunci di Manajemen Kunci"
            rows_html += (
                '<div class="key-status-row">'
                f'<div><div class="key-status-name">{html.escape(user["name"])}</div>'
                f'<div class="key-status-detail">{detail}</div></div>'
                f'{badge}'
                '</div>'
            )

        st.markdown(
            f"""
<div class="panel-card">
<div class="panel-title">Status Kunci RSA Pengguna</div>
<p class="panel-subtitle">Ketersediaan file PEM di folder <span class="mono-code">keys/</span></p>
{rows_html}
</div>
            """,
            unsafe_allow_html=True,
        )

    with right_col:
        if not recent_history:
            st.markdown(
                f"""
<div class="panel-card">
<div class="panel-title">Aktivitas Pesan Terbaru</div>
<p class="panel-subtitle">Ringkasan metadata tanpa menampilkan plaintext pesan.</p>
<div class="empty-state">
<div style="color: #64748B;">{ICONS['inbox']}</div>
<div class="empty-state-title">Belum Ada Aktivitas Pesan</div>
<div class="empty-state-desc">
Penyimpanan pesan lokal (<span class="mono-code">storage/messages.json</span>) saat ini masih kosong.
Kirim pesan terenkripsi pertama Anda melalui menu <strong>Kirim Pesan</strong>.
</div>
</div>
</div>
                """,
                unsafe_allow_html=True,
            )
        else:
            activity_rows = ""
            for item in recent_history:
                s_name = user_display_name(item["sender"], users)
                r_name = user_display_name(item["receiver"], users)
                activity_rows += (
                    '<div class="key-status-row">'
                    f'<div><div class="key-status-name">'
                    f'<span class="mono-code">{html.escape(item["message_id"])}</span> '
                    f'{html.escape(s_name)} → {html.escape(r_name)}</div>'
                    f'<div class="key-status-detail">{html.escape(item["timestamp"])}</div></div>'
                    f'{status_badge_html(item["status"])}'
                    '</div>'
                )
            st.markdown(
                f"""
<div class="panel-card">
<div class="panel-title">Aktivitas Pesan Terbaru</div>
<p class="panel-subtitle">Menampilkan maksimal 5 pesan terakhir (metadata saja).</p>
{activity_rows}
</div>
                """,
                unsafe_allow_html=True,
            )

    render_notice(
        "<strong>Catatan Keamanan & Cakupan Simulasi:</strong> Aplikasi ini menggunakan "
        "<em>Hybrid Encryption</em> (<strong>AES-256-GCM + RSA-OAEP-SHA256</strong>) untuk "
        "memberikan kerahasiaan pesan dan autentikasi integritas ciphertext. Aplikasi ini "
        "merupakan simulasi pembelajaran lokal dan <strong>belum</strong> menyertakan tanda "
        "tangan digital maupun autentikasi identitas pengirim."
    )


def render_users(users: list[dict[str, str]]) -> None:
    # Halaman Pengguna: tampilkan kartu Panji & Ridho dan tombol untuk berpindah akun aktif
    render_page_header("users", "Akun Tetap")
    consume_flash_message()

    active_user = get_active_user(st.session_state, users)
    active_id = active_user["id"]

    render_notice(
        "Pilih akun aktif di bawah ini. Seluruh halaman seperti <strong>Dashboard</strong>, "
        "<strong>Kirim Pesan</strong>, dan <strong>Kotak Masuk</strong> akan otomatis "
        "menyesuaikan pengguna aktif."
    )

    cols = st.columns(len(users), gap="large")
    for idx, user in enumerate(users):
        uid = user["id"]
        uname = user["name"]
        is_active = uid == active_id
        info = get_key_status(uid)
        pair_complete = bool(info["pair_complete"])

        if pair_complete:
            key_badge = '<span class="badge badge-success">Kunci Lengkap</span>'
            time_text = str(info["created_at"] or "-")
        elif info["public_exists"] or info["private_exists"]:
            key_badge = '<span class="badge badge-danger">Tidak Lengkap</span>'
            time_text = "Perlu diperbaiki"
        else:
            key_badge = '<span class="badge badge-danger">Belum Ada Kunci</span>'
            time_text = "Belum dibuat"

        active_badge = (
            '<span class="badge badge-info">Pengguna Aktif</span>'
            if is_active
            else '<span class="badge badge-neutral">Tidak Aktif</span>'
        )

        with cols[idx]:
            st.markdown(
                f"""
<div class="panel-card">
<div class="profile-header">
<div class="profile-identity">
<div class="avatar-circle avatar-lg">{html.escape(uname[0].upper())}</div>
<div>
<div class="profile-name">{html.escape(uname)}</div>
<div class="profile-id">id: {html.escape(uid)}</div>
</div>
</div>
{active_badge}
</div>
<div class="meta-grid">
<div class="meta-item">
<div class="meta-label">Status Kunci RSA</div>
<div class="meta-value" style="margin-top: 0.35rem;">{key_badge}</div>
</div>
<div class="meta-item">
<div class="meta-label">Direktori Kunci</div>
<div class="meta-value"><span class="mono-code">keys/{html.escape(uid)}/</span></div>
</div>
<div class="meta-item">
<div class="meta-label">Waktu Pembuatan</div>
<div class="meta-value">{html.escape(time_text)}</div>
</div>
<div class="meta-item">
<div class="meta-label">Standar Kunci</div>
<div class="meta-value">RSA-{RSA_KEY_SIZE}</div>
</div>
</div>
</div>
                """,
                unsafe_allow_html=True,
            )

            btn_label = "Sedang Aktif" if is_active else f"Beralih ke {uname}"
            if st.button(
                btn_label,
                key=f"switch_user_{uid}",
                type="secondary" if is_active else "primary",
                disabled=is_active,
                width="stretch",
            ):
                try:
                    switched = set_active_user(st.session_state, uid, users)
                    clear_transient_message_state()
                    st.session_state["flash_message"] = (
                        "success",
                        f"Akun aktif berhasil dipindahkan ke {switched['name']}.",
                    )
                    st.rerun()
                except UserDataError as exc:
                    st.error(str(exc))


def render_keys(users: list[dict[str, str]]) -> None:
    # Halaman Manajemen Kunci: buat, lihat/unduh Public Key, verifikasi password, ganti, atau hapus kunci RSA
    render_page_header("keys", "RSA-2048 · PEM")
    consume_flash_message()

    user_options = {user["name"]: user["id"] for user in users}
    selected_name = st.selectbox(
        "Pilih Pengguna",
        list(user_options.keys()),
        key="key_mgmt_selected_user",
    )
    selected_id = user_options[selected_name]
    info = get_key_status(selected_id)

    pub_ok = bool(info["public_exists"])
    priv_ok = bool(info["private_exists"])
    pair_ok = bool(info["pair_complete"])
    priv_encrypted = is_private_key_encrypted(selected_id) if priv_ok else False
    created_at = str(info["created_at"]) if info["created_at"] else "Belum tersedia"

    st.write("")
    left_col, right_col = st.columns([1.05, 1.25], gap="large")

    with left_col:
        st.markdown(
            f"""
<div class="panel-card">
<div class="panel-title">Status Pasangan Kunci — {html.escape(selected_name)}</div>
<p class="panel-subtitle">Standar kriptografi asimetris yang digunakan aplikasi.</p>
<div class="meta-grid">
<div class="meta-item">
<div class="meta-label">Algoritma</div>
<div class="meta-value">RSA {RSA_KEY_SIZE}-bit</div>
</div>
<div class="meta-item">
<div class="meta-label">Skema Padding</div>
<div class="meta-value">OAEP · SHA-256</div>
</div>
<div class="meta-item">
<div class="meta-label">Public Key</div>
<div class="meta-value" style="color: {'#4ADE80' if pub_ok else '#F87171'};">
{'Tersedia' if pub_ok else 'Belum dibuat'}
</div>
</div>
<div class="meta-item">
<div class="meta-label">Private Key</div>
<div class="meta-value" style="color: {'#4ADE80' if (priv_ok and priv_encrypted) else '#F87171'};">
{'Terenkripsi' if (priv_ok and priv_encrypted) else ('Tidak Terenkripsi!' if priv_ok else 'Belum dibuat')}
</div>
</div>
<div class="meta-item" style="grid-column: span 2;">
<div class="meta-label">Waktu Pembuatan Kunci</div>
<div class="meta-value">{html.escape(created_at)}</div>
</div>
</div>
</div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            """
<div class="panel-card">
<div class="panel-title">Keamanan Penyimpanan Private Key</div>
<p class="panel-subtitle">Prinsip perlindungan kunci pada RSA Secure Message.</p>
<div class="key-status-row">
<div>
<div class="key-status-name">Enkripsi berbasis password</div>
<div class="key-status-detail">Private Key disimpan dalam format PKCS#8 PEM terenkripsi. Password tidak pernah disimpan ke JSON atau kode sumber.</div>
</div>
<span class="badge badge-cyan">PEM</span>
</div>
<div class="key-status-row">
<div>
<div class="key-status-name">Tidak ditampilkan di layar</div>
<div class="key-status-detail">Isi Private Key tidak pernah ditampilkan dalam bentuk teks terbuka pada halaman aplikasi.</div>
</div>
<span class="badge badge-success">Aman</span>
</div>
<div class="key-status-row">
<div>
<div class="key-status-name">Dikecualikan dari Git</div>
<div class="key-status-detail">Folder <span class="mono-code">keys/</span> sudah terdaftar di <span class="mono-code">.gitignore</span>.</div>
</div>
<span class="badge badge-info">Git Ignore</span>
</div>
</div>
            """,
            unsafe_allow_html=True,
        )

    with right_col:
        if not pair_ok:
            if pub_ok or priv_ok:
                st.warning(
                    f"Pasangan kunci untuk {selected_name} tidak lengkap (salah satu file hilang). "
                    "Buat pasangan kunci baru di bawah ini setelah mencentang konfirmasi."
                )
            else:
                st.info(
                    f"{selected_name} belum memiliki pasangan kunci RSA. "
                    "Silakan buat pasangan kunci terlebih dahulu dengan password pelindung Private Key."
                )

            with st.container(border=True):
                st.markdown(
                    f"""
<div class="panel-title">Generate Key Pair — {html.escape(selected_name)}</div>
<p class="panel-subtitle">Password ini akan diperlukan setiap kali {html.escape(selected_name)} membuka/mendekripsi pesan.</p>
                    """,
                    unsafe_allow_html=True,
                )
                with st.form(f"generate_key_form_{selected_id}", clear_on_submit=True, border=False):
                    password = st.text_input(
                        "Password Private Key",
                        type="password",
                        placeholder=f"Minimal {MIN_PASSWORD_LENGTH} karakter",
                    )
                    confirm_password = st.text_input(
                        "Konfirmasi Password",
                        type="password",
                        placeholder="Ulangi password Private Key",
                    )
                    overwrite_needed = pub_ok or priv_ok
                    confirm_overwrite = True
                    if overwrite_needed:
                        confirm_overwrite = st.checkbox(
                            "Saya mengerti file kunci lama yang tidak lengkap akan ditimpa."
                        )

                    submitted = st.form_submit_button(
                        "Generate Key Pair",
                        type="primary",
                        width="stretch",
                    )
                    if submitted:
                        try:
                            validate_password_input(password, confirm_password)
                            if overwrite_needed and not confirm_overwrite:
                                st.warning("Centang konfirmasi terlebih dahulu sebelum menimpa kunci lama.")
                            else:
                                with st.spinner(
                                    f"Membuat pasangan kunci RSA-{RSA_KEY_SIZE} untuk {selected_name}..."
                                ):
                                    private_key, public_key = generate_rsa_key_pair()
                                    save_key_pair(
                                        selected_id,
                                        private_key,
                                        public_key,
                                        password,
                                        overwrite=overwrite_needed,
                                    )
                                st.session_state["flash_message"] = (
                                    "success",
                                    f"Pasangan kunci RSA-{RSA_KEY_SIZE} untuk {selected_name} berhasil dibuat "
                                    "dan Private Key tersimpan dalam format PEM terenkripsi.",
                                )
                                st.rerun()
                        except (InvalidPasswordError, KeyAlreadyExistsError, KeyManagerError) as exc:
                            st.error(str(exc))
        else:
            try:
                public_pem_text = read_public_key_pem(selected_id)
                with st.container(border=True):
                    st.markdown(
                        f"""
<div class="panel-title">Public Key — {html.escape(selected_name)}</div>
<p class="panel-subtitle">Kunci ini aman dibagikan kepada pengguna lain untuk keperluan enkripsi pesan ke {html.escape(selected_name)}.</p>
                        """,
                        unsafe_allow_html=True,
                    )
                    st.code(public_pem_text, language="text")
                    st.download_button(
                        label=f"Download Public Key ({selected_id}_public_key.pem)",
                        data=public_pem_text.encode("utf-8"),
                        file_name=f"{selected_id}_public_key.pem",
                        mime="application/x-pem-file",
                        width="stretch",
                    )
            except (KeyNotFoundError, InvalidKeyFormatError, KeyManagerError) as exc:
                st.error(str(exc))

            st.write("")
            with st.expander("Verifikasi Password Private Key"):
                st.caption(
                    "Gunakan panel ini untuk memastikan password dapat membuka file "
                    "`private_key.pem` terenkripsi. Private Key tetap tidak ditampilkan."
                )
                with st.form(f"verify_key_form_{selected_id}", clear_on_submit=True, border=False):
                    check_pwd = st.text_input(
                        "Password Private Key",
                        type="password",
                        placeholder="Masukkan password untuk verifikasi",
                    )
                    verify_clicked = st.form_submit_button(
                        "Verifikasi Password",
                        width="stretch",
                    )
                    if verify_clicked:
                        try:
                            with st.spinner("Memverifikasi Private Key terenkripsi..."):
                                load_private_key(selected_id, check_pwd)
                            st.success(
                                f"Berhasil! Password valid dan Private Key milik {selected_name} dapat dimuat."
                            )
                        except (InvalidPasswordError, KeyNotFoundError, InvalidKeyFormatError, KeyManagerError) as exc:
                            st.error(str(exc))

            with st.expander("Ganti Pasangan Kunci (Perlu Konfirmasi)"):
                st.warning(
                    "Mengganti pasangan kunci akan membuat pesan lama yang dienkripsi dengan "
                    "Public Key sebelumnya tidak dapat didekripsi lagi."
                )
                with st.form(f"replace_key_form_{selected_id}", clear_on_submit=True, border=False):
                    new_password = st.text_input(
                        "Password Private Key Baru",
                        type="password",
                        placeholder=f"Minimal {MIN_PASSWORD_LENGTH} karakter",
                    )
                    new_confirm = st.text_input(
                        "Konfirmasi Password Baru",
                        type="password",
                        placeholder="Ulangi password baru",
                    )
                    confirm_replace = st.checkbox(
                        f"Saya mengerti risiko ini dan ingin mengganti pasangan kunci {selected_name}."
                    )
                    replace_clicked = st.form_submit_button(
                        "Ganti Pasangan Kunci",
                        type="primary",
                        width="stretch",
                    )
                    if replace_clicked:
                        if not confirm_replace:
                            st.warning("Centang kotak konfirmasi sebelum mengganti pasangan kunci.")
                        else:
                            try:
                                validate_password_input(new_password, new_confirm)
                                with st.spinner(
                                    f"Membuat pasangan kunci baru untuk {selected_name}..."
                                ):
                                    private_key, public_key = generate_rsa_key_pair()
                                    save_key_pair(
                                        selected_id,
                                        private_key,
                                        public_key,
                                        new_password,
                                        overwrite=True,
                                    )
                                clear_transient_message_state()
                                st.session_state["flash_message"] = (
                                    "success",
                                    f"Pasangan kunci RSA-{RSA_KEY_SIZE} milik {selected_name} berhasil diganti.",
                                )
                                st.rerun()
                            except (InvalidPasswordError, KeyManagerError) as exc:
                                st.error(str(exc))

            with st.expander("Hapus Pasangan Kunci (Perlu Konfirmasi)"):
                st.warning(
                    "Menghapus pasangan kunci akan menghapus file `public_key.pem` dan "
                    "`private_key.pem` milik pengguna ini secara permanen."
                )
                confirm_delete = st.checkbox(
                    f"Saya yakin ingin menghapus pasangan kunci {selected_name}.",
                    key=f"confirm_delete_{selected_id}",
                )
                if st.button(
                    f"Hapus Kunci {selected_name}",
                    key=f"btn_delete_{selected_id}",
                    disabled=not confirm_delete,
                    width="stretch",
                ):
                    try:
                        delete_key_pair(selected_id)
                        clear_transient_message_state()
                        st.session_state["flash_message"] = (
                            "warning",
                            f"Pasangan kunci milik {selected_name} telah dihapus.",
                        )
                        st.rerun()
                    except KeyManagerError as exc:
                        st.error(str(exc))


def render_send(users: list[dict[str, str]]) -> None:
    # Halaman Kirim Pesan: validasi input, jalankan enkripsi hybrid, dan simpan paket Base64 ke JSON
    render_page_header("send", "Hybrid Encryption")
    consume_flash_message()

    active_user = get_active_user(st.session_state, users)
    sender_id = active_user["id"]
    sender_name = active_user["name"]
    other_users = get_other_users(sender_id, users)
    receiver_options = {user["name"]: user["id"] for user in other_users}
    valid_ids = [user["id"] for user in users]

    left_col, right_col = st.columns([1.28, 1], gap="large")

    with left_col:
        with st.container(border=True):
            st.markdown(
                f"""
<div class="panel-title">Formulir Pengiriman Pesan</div>
<p class="panel-subtitle">Pengirim aktif: <strong style="color:#F1F5F9;">{html.escape(sender_name)}</strong> · Metode: <span class="mono-code">{html.escape(ALGORITHM_NAME)}</span></p>
                """,
                unsafe_allow_html=True,
            )
            form_nonce = st.session_state.get("send_form_nonce", 0)
            with st.form(f"send_message_form_{sender_id}_{form_nonce}", clear_on_submit=False, border=False):
                selected_receiver_name = st.selectbox(
                    "Penerima Pesan",
                    list(receiver_options.keys()),
                )
                selected_receiver_id = receiver_options[selected_receiver_name]
                receiver_key_info = get_key_status(selected_receiver_id)

                if not receiver_key_info["public_exists"]:
                    st.warning(
                        f"Public Key milik {selected_receiver_name} belum tersedia. "
                        f"Buat pasangan kunci untuk {selected_receiver_name} di menu Manajemen Kunci terlebih dahulu."
                    )

                message_text = st.text_area(
                    "Isi Pesan",
                    placeholder=f"Tulis pesan rahasia untuk {selected_receiver_name}...",
                    height=155,
                )

                submit_send = st.form_submit_button(
                    "Enkripsi dan Kirim",
                    type="primary",
                    width="stretch",
                )

                if submit_send:
                    if selected_receiver_id == sender_id:
                        st.error("Anda tidak dapat mengirim pesan kepada diri sendiri.")
                    elif not message_text or not message_text.strip():
                        st.error("Isi pesan tidak boleh kosong.")
                    elif not receiver_key_info["public_exists"]:
                        st.error(
                            f"Public Key milik {selected_receiver_name} tidak ditemukan. "
                            "Silakan buat pasangan kunci penerima terlebih dahulu."
                        )
                    else:
                        try:
                            with st.spinner("Mengenkripsi pesan dan menyimpan paket terenkripsi..."):
                                encrypted_package = encrypt_message_for_user(
                                    message_text,
                                    selected_receiver_id,
                                )
                                saved_record = save_message(
                                    sender_id=sender_id,
                                    receiver_id=selected_receiver_id,
                                    encrypted_package=encrypted_package,
                                    valid_user_ids=valid_ids,
                                )
                            # Simpan sementara di memori sesi untuk panel penjelasan (tidak ditulis ke JSON)
                            st.session_state["last_sent_detail"] = {
                                "message_id": saved_record["message_id"],
                                "sender_id": sender_id,
                                "sender_name": sender_name,
                                "receiver_name": selected_receiver_name,
                                "timestamp": saved_record["timestamp"],
                                "algorithm": saved_record["algorithm"],
                                "plaintext": message_text,
                                "encrypted_message": saved_record["encrypted_message"],
                                "encrypted_aes_key": saved_record["encrypted_aes_key"],
                                "nonce": saved_record["nonce"],
                            }
                            st.session_state["send_form_nonce"] = form_nonce + 1
                            st.session_state["flash_message"] = (
                                "success",
                                f"Pesan {saved_record['message_id']} berhasil dienkripsi dan dikirim "
                                f"kepada {selected_receiver_name}.",
                            )
                            st.rerun()
                        except (EncryptionError, MessageValidationError, MessageStorageError) as exc:
                            st.error(str(exc))

    with right_col:
        st.markdown(
            """
<div class="panel-card">
<div class="panel-title">Ringkasan Metode Enkripsi</div>
<p class="panel-subtitle">Pendekatan Hybrid Encryption untuk keamanan dan efisiensi.</p>
<div class="key-status-row">
<div>
<div class="key-status-name">1. Kunci Sesi Acak</div>
<div class="key-status-detail">Kunci AES 256-bit dan nonce unik 96-bit dibuat otomatis per pesan.</div>
</div>
<span class="badge badge-cyan">AES-256</span>
</div>
<div class="key-status-row">
<div>
<div class="key-status-name">2. Enkripsi Pesan</div>
<div class="key-status-detail">Isi pesan dienkripsi dengan AES-256-GCM beserta authentication tag.</div>
</div>
<span class="badge badge-info">GCM</span>
</div>
<div class="key-status-row">
<div>
<div class="key-status-name">3. Enkripsi Kunci AES</div>
<div class="key-status-detail">Kunci AES dibungkus dengan Public Key penerima via RSA-OAEP-SHA256.</div>
</div>
<span class="badge badge-info">RSA-2048</span>
</div>
</div>
            """,
            unsafe_allow_html=True,
        )

    # Panel Detail Proses Enkripsi setelah pesan berhasil dikirim pada sesi ini
    last_sent = st.session_state.get("last_sent_detail")
    if last_sent and last_sent.get("sender_id") == sender_id:
        st.write("")
        with st.container(border=True):
            st.markdown(
                f"""
<div class="panel-title">Detail Proses Enkripsi — <span class="mono-code">{html.escape(last_sent['message_id'])}</span></div>
<p class="panel-subtitle">
Dikirim dari <strong>{html.escape(last_sent['sender_name'])}</strong> kepada
<strong>{html.escape(last_sent['receiver_name'])}</strong> pada {html.escape(last_sent['timestamp'])}.
Plaintext di bawah ini hanya ditampilkan sementara pada sesi ini dan <strong>tidak</strong> disimpan ke JSON.
</p>
<div class="step-row">
<div class="step-title">1. Pesan Asli (Plaintext)</div>
<div class="step-desc">Teks awal sebelum proses enkripsi dijalankan.</div>
<div class="plaintext-preview" style="margin-top: 0.45rem;">{html.escape(last_sent['plaintext'])}</div>
</div>
<div class="step-row">
<div class="step-title">2. Pembuatan Kunci AES-256 & Nonce Acak</div>
<div class="step-desc">Sistem membuat kunci sesi AES 256-bit dan nonce unik 12 byte (96-bit) secara acak. Demi keamanan, kunci AES asli tidak ditampilkan.</div>
</div>
<div class="step-row">
<div class="step-title">3. Enkripsi Pesan dengan AES-256-GCM</div>
<div class="step-desc">Isi pesan dienkripsi menjadi ciphertext dan dilengkapi authentication tag untuk mendeteksi perubahan data.</div>
</div>
<div class="step-row">
<div class="step-title">4. Enkripsi Kunci AES dengan RSA-OAEP-SHA256</div>
<div class="step-desc">Kunci AES dienkripsi menggunakan Public Key milik <strong>{html.escape(last_sent['receiver_name'])}</strong> agar hanya Private Key miliknya yang dapat membukanya.</div>
</div>
<div class="step-title" style="margin-top: 0.85rem; margin-bottom: 0.3rem;">5. Hasil Akhir Ciphertext (Base64 — Dapat Disalin)</div>
<div class="step-desc" style="margin-bottom: 0.45rem;">
Ciphertext di bawah ini bukan pesan asli dan <strong>tidak dapat dibaca</strong> tanpa proses dekripsi yang benar menggunakan Private Key penerima.
</div>
                """,
                unsafe_allow_html=True,
            )
            st.code(last_sent["encrypted_message"], language="text")


def render_inbox(users: list[dict[str, str]]) -> None:
    # Halaman Kotak Masuk: tampilkan pesan masuk milik akun aktif dan dekripsi memakai password Private Key
    render_page_header("inbox", "Dekripsi Terverifikasi")
    consume_flash_message()

    active_user = get_active_user(st.session_state, users)
    active_id = active_user["id"]
    active_name = active_user["name"]

    try:
        inbox_messages = get_inbox_messages(active_id)
    except MessageStorageError as exc:
        st.error(str(exc))
        return

    if not inbox_messages:
        st.markdown(
            f"""
<div class="panel-card">
<div class="panel-title">Daftar Pesan Masuk — {html.escape(active_name)}</div>
<p class="panel-subtitle">Pesan tersimpan sebagai ciphertext Base64 dan memerlukan password Private Key penerima untuk dibuka.</p>
<div class="empty-state">
<div style="color: #64748B;">{ICONS['lock']}</div>
<div class="empty-state-title">Kotak Masuk Masih Kosong</div>
<div class="empty-state-desc">
Belum ada paket pesan terenkripsi yang ditujukan untuk {html.escape(active_name)}.
Beralih ke akun pengirim melalui menu <strong>Pengguna</strong> untuk mengirim pesan uji.
</div>
</div>
</div>
            """,
            unsafe_allow_html=True,
        )
        return

    list_col, detail_col = st.columns([1.0, 1.35], gap="large")
    selected_id = st.session_state.get("selected_inbox_msg_id")
    valid_inbox_ids = {msg["message_id"] for msg in inbox_messages}
    if selected_id not in valid_inbox_ids:
        selected_id = inbox_messages[0]["message_id"]
        st.session_state["selected_inbox_msg_id"] = selected_id

    with list_col:
        st.markdown(
            f"""
<div class="panel-card" style="padding: 1rem 1.1rem; margin-bottom: 0.75rem;">
<div class="panel-title">Pesan Masuk — {html.escape(active_name)}</div>
<p class="panel-subtitle" style="margin-bottom: 0;">Total {len(inbox_messages)} pesan terenkripsi diterima.</p>
</div>
            """,
            unsafe_allow_html=True,
        )

        for msg in inbox_messages:
            msg_id = msg["message_id"]
            sender_name = user_display_name(str(msg.get("sender", "")), users)
            ts = str(msg.get("timestamp", "-"))
            status = str(msg.get("status", "unread"))
            is_selected = msg_id == selected_id

            with st.container(border=True):
                st.markdown(
                    f"""
<div style="display:flex; align-items:center; justify-content:space-between; gap:0.5rem;">
<div>
<span class="mono-code">{html.escape(msg_id)}</span>
<strong style="margin-left:0.35rem; color:#F1F5F9;">Dari {html.escape(sender_name)}</strong>
</div>
{status_badge_html(status)}
</div>
<div style="font-size:0.78rem; color:#94A3B8; margin:0.4rem 0 0.65rem 0;">{html.escape(ts)}</div>
                    """,
                    unsafe_allow_html=True,
                )
                if st.button(
                    "Sedang Dibuka" if is_selected else "Buka Pesan",
                    key=f"open_msg_{msg_id}",
                    type="primary" if is_selected else "secondary",
                    disabled=is_selected,
                    width="stretch",
                ):
                    st.session_state["selected_inbox_msg_id"] = msg_id
                    st.rerun()

    with detail_col:
        try:
            active_msg = get_message_for_receiver(selected_id, active_id)
        except (MessageAccessError, MessageNotFoundError, MessageStorageError) as exc:
            st.error(str(exc))
            return

        sender_name = user_display_name(str(active_msg.get("sender", "")), users)
        msg_status = str(active_msg.get("status", "unread"))
        key_info = get_key_status(active_id)
        decrypted_cache = st.session_state.get("decrypted_cache") or {}
        cache_key = (active_id, active_msg["message_id"])
        cached_plaintext = decrypted_cache.get(cache_key)

        with st.container(border=True):
            st.markdown(
                f"""
<div style="display:flex; align-items:flex-start; justify-content:space-between; gap:0.75rem; margin-bottom:0.75rem;">
<div>
<div class="panel-title">Detail Pesan <span class="mono-code">{html.escape(active_msg['message_id'])}</span></div>
<p class="panel-subtitle" style="margin-bottom:0;">Dari <strong>{html.escape(sender_name)}</strong> · {html.escape(str(active_msg.get('timestamp', '-')))}</p>
</div>
{status_badge_html(msg_status)}
</div>
<div class="meta-grid" style="margin-bottom:0.85rem;">
<div class="meta-item">
<div class="meta-label">Pengirim</div>
<div class="meta-value">{html.escape(sender_name)}</div>
</div>
<div class="meta-item">
<div class="meta-label">Metode Enkripsi</div>
<div class="meta-value" style="font-size:0.8rem;">{html.escape(str(active_msg.get('algorithm', '-')))}</div>
</div>
</div>
<div style="font-size:0.78rem; color:#94A3B8; margin-bottom:0.35rem; font-weight:600; text-transform:uppercase; letter-spacing:0.04em;">Ciphertext (Base64)</div>
                """,
                unsafe_allow_html=True,
            )
            st.code(str(active_msg.get("encrypted_message", "")), language="text")

            if cached_plaintext is not None:
                st.markdown(
                    f"""
<div class="decrypted-box">
<div class="decrypted-label">Pesan Asli Berhasil Didekripsi & Terverifikasi AES-GCM</div>
<div class="decrypted-text">{html.escape(cached_plaintext)}</div>
</div>
                    """,
                    unsafe_allow_html=True,
                )
                st.write("")
                if st.button(
                    "Tutup Pesan Asli",
                    key=f"hide_plain_{active_msg['message_id']}",
                    width="stretch",
                ):
                    decrypted_cache.pop(cache_key, None)
                    st.session_state["decrypted_cache"] = decrypted_cache
                    st.rerun()
            else:
                if not key_info["private_exists"]:
                    st.warning(
                        f"Private Key milik {active_name} tidak ditemukan. "
                        "Anda tidak dapat mendekripsi pesan tanpa Private Key yang sesuai."
                    )

                with st.form(
                    f"decrypt_form_{active_id}_{active_msg['message_id']}",
                    clear_on_submit=True,
                    border=False,
                ):
                    decrypt_password = st.text_input(
                        f"Password Private Key ({active_name})",
                        type="password",
                        placeholder="Masukkan password untuk membuka pesan",
                    )
                    decrypt_clicked = st.form_submit_button(
                        "Dekripsi Pesan",
                        type="primary",
                        width="stretch",
                    )
                    if decrypt_clicked:
                        if not decrypt_password:
                            st.error("Masukkan password Private Key terlebih dahulu.")
                        elif not key_info["private_exists"]:
                            st.error(f"Private Key milik {active_name} tidak ditemukan.")
                        else:
                            try:
                                with st.spinner("Mendekripsi kunci AES dan memvalidasi tag AES-GCM..."):
                                    # Pastikan akses milik penerima sebelum dekripsi
                                    verified_msg = get_message_for_receiver(
                                        active_msg["message_id"],
                                        active_id,
                                    )
                                    plaintext = decrypt_message_for_user(
                                        verified_msg,
                                        active_id,
                                        decrypt_password,
                                    )
                                    mark_message_as_read(verified_msg["message_id"], active_id)

                                decrypted_cache[cache_key] = plaintext
                                st.session_state["decrypted_cache"] = decrypted_cache
                                st.session_state["flash_message"] = (
                                    "success",
                                    f"Pesan {verified_msg['message_id']} berhasil didekripsi dan status diubah menjadi Read.",
                                )
                                st.rerun()
                            except (
                                MessageIntegrityError,
                                DecryptionError,
                                MessageAccessError,
                                MessageNotFoundError,
                                MessageStorageError,
                            ) as exc:
                                st.error(str(exc))


def render_history(users: list[dict[str, str]]) -> None:
    # Halaman Riwayat Pesan: tampilkan metadata pengiriman saja tanpa plaintext atau password
    render_page_header("history", "Metadata Saja")

    render_notice(
        "Halaman ini hanya menampilkan metadata pengiriman (ID, pengirim, penerima, waktu, "
        "status, dan metode enkripsi). Plaintext pesan dan password Private Key tidak pernah "
        "disimpan maupun ditampilkan."
    )

    filter_options = {"Semua": None}
    for user in users:
        filter_options[user["name"]] = user["id"]

    fc1, fc2 = st.columns(2, gap="medium")
    with fc1:
        sender_label = st.selectbox("Filter Pengirim", list(filter_options.keys()), key="hist_sender")
    with fc2:
        receiver_label = st.selectbox("Filter Penerima", list(filter_options.keys()), key="hist_receiver")

    try:
        rows = get_message_history(
            sender_filter=filter_options[sender_label],
            receiver_filter=filter_options[receiver_label],
        )
    except MessageStorageError as exc:
        st.error(str(exc))
        return

    st.write("")
    if not rows:
        st.markdown(
            f"""
<div class="panel-card">
<div class="panel-title">Riwayat Aktivitas Pengiriman</div>
<p class="panel-subtitle">Hasil filter saat ini tidak menemukan catatan pesan.</p>
<div class="empty-state">
<div style="color: #64748B;">{ICONS['history']}</div>
<div class="empty-state-title">Belum Ada Riwayat Tercatat</div>
<div class="empty-state-desc">
Setiap pesan terenkripsi yang dikirim akan dicatat metadatanya di
<span class="mono-code">storage/messages.json</span> tanpa menyimpan plaintext maupun password Private Key.
</div>
</div>
</div>
            """,
            unsafe_allow_html=True,
        )
        return

    body_html = ""
    for row in rows:
        s_name = user_display_name(row["sender"], users)
        r_name = user_display_name(row["receiver"], users)
        body_html += (
            "<tr>"
            f'<td><span class="mono-code">{html.escape(row["message_id"])}</span></td>'
            f'<td>{html.escape(s_name)}</td>'
            f'<td>{html.escape(r_name)}</td>'
            f'<td>{html.escape(row["timestamp"])}</td>'
            f'<td>{status_badge_html(row["status"])}</td>'
            f'<td style="color:#94A3B8; font-size:0.79rem;">{html.escape(row["algorithm"])}</td>'
            "</tr>"
        )

    st.markdown(
        f"""
<div class="panel-card">
<div class="panel-title">Riwayat Aktivitas Pengiriman ({len(rows)} Pesan)</div>
<p class="panel-subtitle">Data diambil dari <span class="mono-code">storage/messages.json</span> (metadata saja).</p>
<div class="table-wrap">
<table class="cyber-table">
<thead>
<tr>
<th>ID Pesan</th>
<th>Pengirim</th>
<th>Penerima</th>
<th>Waktu Pengiriman</th>
<th>Status</th>
<th>Metode Enkripsi</th>
</tr>
</thead>
<tbody>
{body_html}
</tbody>
</table>
</div>
</div>
        """,
        unsafe_allow_html=True,
    )


# Titik masuk utama untuk menjalankan aplikasi Streamlit
def main() -> None:
    # Inisialisasi halaman, CSS, data pengguna, sidebar, lalu arahkan ke menu yang aktif
    configure_page()
    inject_custom_css()

    try:
        users = load_users()
    except UserDataError as exc:
        st.error(str(exc))
        st.stop()

    init_app_state(users)
    render_sidebar(users)

    current_page = st.session_state["current_page"]
    if current_page == "dashboard":
        render_dashboard(users)
    elif current_page == "users":
        render_users(users)
    elif current_page == "keys":
        render_keys(users)
    elif current_page == "send":
        render_send(users)
    elif current_page == "inbox":
        render_inbox(users)
    elif current_page == "history":
        render_history(users)


if __name__ == "__main__":
    main()

"""
SentinelAgent AVALANCHE 2026 Presentation Generator (Technically Defensible & Projector-Optimized)
Accepted Paper: CSET201
Track: Track 02 - Cybersecurity, Blockchain, Computer Networks & IoT
Authors: Pranav Mahesh Palled (24u0237) & Omkar Gurav (24u0309)
Guide: Dr. Sanjeev S. Sannakki (Professor, Dept. of CSE, KLS GIT)
Institution: KLS Gogte Institute of Technology, Belagavi
"""

import os
import sys
from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE, MSO_CONNECTOR

# ==========================================
# CONSTANTS & PALETTE (Cybersecurity Dark Theme)
# ==========================================
SLIDE_WIDTH = Inches(13.333)
SLIDE_HEIGHT = Inches(7.5)

# Background & Container Surfaces
COLOR_BG_DARK = RGBColor(11, 17, 32)        # #0B1120 Deep navy
COLOR_CARD_BG = RGBColor(22, 32, 50)        # #162032 Container surface
COLOR_CARD_BORDER = RGBColor(51, 65, 85)    # #334155 Container border
COLOR_DIAGRAM_BG = RGBColor(15, 23, 42)     # #0F172A Dark container for native diagrams
COLOR_BOX_BG = RGBColor(30, 41, 59)         # #1E293B Nested box background

# Accent Colors
COLOR_CYAN = RGBColor(56, 189, 248)         # #38BDF8 Primary Tech Accent
COLOR_CYAN_DARK = RGBColor(14, 116, 144)    # #0E7490 Subtle cyan border
COLOR_EMERALD = RGBColor(16, 185, 129)      # #10B981 Verification / Success
COLOR_AMBER = RGBColor(245, 158, 11)        # #F59E0B Warning / Alert / Metric
COLOR_CRIMSON = RGBColor(239, 68, 68)       # #EF4444 Danger / Threat / Attack
COLOR_PURPLE = RGBColor(168, 85, 247)       # #A855F7 AI / Reasoning

# High-Contrast Text Colors
COLOR_TEXT_WHITE = RGBColor(255, 255, 255)  # Pure White (Headings)
COLOR_TEXT_BODY = RGBColor(226, 232, 240)   # #E2E8F0 Crisp light slate (Body text)
COLOR_TEXT_MUTED = RGBColor(203, 213, 225)  # #CBD5E1 Muted light slate (Sub-bullets)
COLOR_TEXT_DIM = RGBColor(148, 163, 184)    # #94A3B8 Slate dim (Footer & Metadata)

FONT_HEADING = "Segoe UI"
FONT_BODY = "Segoe UI"
FONT_MONO = "Consolas"

FIGURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "figures"))
OUTPUT_PPTX = os.path.abspath(os.path.join(os.path.dirname(__file__), "SentinelAgent_AVALANCHE_2026_CSET201_Pranav_Omkar.pptx"))

TOTAL_SLIDES = 14

def set_slide_background(slide):
    """Fills slide background with dark navy color."""
    bg_shape = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, 0, 0, SLIDE_WIDTH, SLIDE_HEIGHT
    )
    bg_shape.fill.solid()
    bg_shape.fill.fore_color.rgb = COLOR_BG_DARK
    bg_shape.line.fill.background()
    return bg_shape

def add_header(slide, title_text, subtitle_text, category_tag, slide_idx):
    """Adds a standardized academic header and footer bar."""
    # Top Category Pill
    pill = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(0.38), Inches(3.2), Inches(0.26)
    )
    pill.fill.solid()
    pill.fill.fore_color.rgb = RGBColor(15, 23, 42)
    pill.line.color.rgb = COLOR_CYAN_DARK
    pill.line.width = Pt(1)
    tf_pill = pill.text_frame
    tf_pill.word_wrap = True
    tf_pill.vertical_anchor = MSO_ANCHOR.MIDDLE
    p_pill = tf_pill.paragraphs[0]
    p_pill.text = category_tag.upper()
    p_pill.font.name = FONT_HEADING
    p_pill.font.size = Pt(9)
    p_pill.font.bold = True
    p_pill.font.color.rgb = COLOR_CYAN
    p_pill.alignment = PP_ALIGN.CENTER

    # Paper ID Badge (Right side)
    badge = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(9.333), Inches(0.38), Inches(3.2), Inches(0.26)
    )
    badge.fill.solid()
    badge.fill.fore_color.rgb = RGBColor(15, 23, 42)
    badge.line.color.rgb = RGBColor(51, 65, 85)
    badge.line.width = Pt(1)
    tf_badge = badge.text_frame
    tf_badge.word_wrap = True
    tf_badge.vertical_anchor = MSO_ANCHOR.MIDDLE
    p_badge = tf_badge.paragraphs[0]
    p_badge.text = "PAPER ID: CSET201 | AVALANCHE 2026"
    p_badge.font.name = FONT_HEADING
    p_badge.font.size = Pt(9)
    p_badge.font.bold = True
    p_badge.font.color.rgb = COLOR_TEXT_MUTED
    p_badge.alignment = PP_ALIGN.CENTER

    # Title & Subtitle Box
    title_box = slide.shapes.add_textbox(Inches(0.8), Inches(0.68), Inches(11.733), Inches(0.95))
    tf = title_box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    
    p_title = tf.paragraphs[0]
    p_title.text = title_text
    p_title.font.name = FONT_HEADING
    p_title.font.size = Pt(21)
    p_title.font.bold = True
    p_title.font.color.rgb = COLOR_TEXT_WHITE

    p_sub = tf.add_paragraph()
    p_sub.text = subtitle_text
    p_sub.font.name = FONT_BODY
    p_sub.font.size = Pt(11.5)
    p_sub.font.color.rgb = COLOR_CYAN

    # Subtle divider line below header
    line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(1.68), Inches(11.733), Pt(1)
    )
    line.fill.solid()
    line.fill.fore_color.rgb = RGBColor(30, 41, 59)
    line.line.fill.background()

    # Footer
    footer_line = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(6.85), Inches(11.733), Pt(1)
    )
    footer_line.fill.solid()
    footer_line.fill.fore_color.rgb = RGBColor(30, 41, 59)
    footer_line.line.fill.background()

    footer_box = slide.shapes.add_textbox(Inches(0.8), Inches(6.92), Inches(5.0), Inches(0.35))
    tff = footer_box.text_frame
    tff.margin_left = tff.margin_right = tff.margin_top = tff.margin_bottom = 0
    pf = tff.paragraphs[0]
    pf.text = "SentinelAgent: AI-Assisted Incident Investigation & Response Simulation"
    pf.font.name = FONT_BODY
    pf.font.size = Pt(9)
    pf.font.color.rgb = COLOR_TEXT_DIM

    # Middle Author tag
    auth_box = slide.shapes.add_textbox(Inches(5.0), Inches(6.92), Inches(4.5), Inches(0.35))
    tfa = auth_box.text_frame
    tfa.margin_left = tfa.margin_right = tfa.margin_top = tfa.margin_bottom = 0
    pa = tfa.paragraphs[0]
    pa.text = "Pranav Mahesh Palled & Omkar Gurav | KLS GIT"
    pa.font.name = FONT_BODY
    pa.font.size = Pt(9)
    pa.font.color.rgb = COLOR_TEXT_MUTED
    pa.alignment = PP_ALIGN.CENTER

    # Slide numbering (Right aligned)
    num_box = slide.shapes.add_textbox(Inches(10.533), Inches(6.92), Inches(2.0), Inches(0.35))
    tfn = num_box.text_frame
    tfn.margin_left = tfn.margin_right = tfn.margin_top = tfn.margin_bottom = 0
    pn = tfn.paragraphs[0]
    pn.text = f"Slide {slide_idx:02d} / {TOTAL_SLIDES:02d}"
    pn.font.name = FONT_BODY
    pn.font.size = Pt(9)
    pn.font.bold = True
    pn.font.color.rgb = COLOR_CYAN
    pn.alignment = PP_ALIGN.RIGHT

def add_card(slide, left, top, width, height, bg_color=COLOR_CARD_BG, border_color=COLOR_CARD_BORDER, border_width=1):
    """Creates a container card with border."""
    card = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height
    )
    card.fill.solid()
    card.fill.fore_color.rgb = bg_color
    if border_color:
        card.line.color.rgb = border_color
        card.line.width = Pt(border_width)
    else:
        card.line.fill.background()
    return card

def add_speaker_notes(slide, notes_text):
    """Adds speaker notes to slide."""
    notes_slide = slide.notes_slide
    tf = notes_slide.notes_text_frame
    tf.text = notes_text

# ==========================================
# SLIDE BUILDERS
# ==========================================

def build_slide_01_title(prs):
    """Slide 1: Title Slide"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)

    glow_card = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(0.6), Inches(11.733), Inches(6.3)
    )
    glow_card.fill.solid()
    glow_card.fill.fore_color.rgb = RGBColor(15, 23, 42)
    glow_card.line.color.rgb = COLOR_CYAN_DARK
    glow_card.line.width = Pt(1.5)

    top_banner = slide.shapes.add_textbox(Inches(1.2), Inches(0.85), Inches(10.933), Inches(0.6))
    tf_top = top_banner.text_frame
    tf_top.word_wrap = True
    p_event = tf_top.paragraphs[0]
    p_event.text = "AVALANCHE 2026 — NATIONAL LEVEL TECHNICAL SYMPOSIUM"
    p_event.font.name = FONT_HEADING
    p_event.font.size = Pt(12)
    p_event.font.bold = True
    p_event.font.color.rgb = COLOR_CYAN
    p_event.alignment = PP_ALIGN.CENTER

    p_track = tf_top.add_paragraph()
    p_track.text = "DEPARTMENT OF COMPUTER SCIENCE & ENGINEERING • FINAL PAPER PRESENTATION"
    p_track.font.name = FONT_HEADING
    p_track.font.size = Pt(10)
    p_track.font.color.rgb = COLOR_TEXT_MUTED
    p_track.alignment = PP_ALIGN.CENTER

    meta_box = slide.shapes.add_textbox(Inches(1.2), Inches(1.5), Inches(10.933), Inches(0.35))
    tf_meta = meta_box.text_frame
    p_meta = tf_meta.paragraphs[0]
    p_meta.text = "PAPER ID: CSET201  •  TRACK 02: CYBERSECURITY, BLOCKCHAIN, COMPUTER NETWORKS & IOT"
    p_meta.font.name = FONT_MONO
    p_meta.font.size = Pt(10.5)
    p_meta.font.bold = True
    p_meta.font.color.rgb = COLOR_EMERALD
    p_meta.alignment = PP_ALIGN.CENTER

    title_box = slide.shapes.add_textbox(Inches(1.2), Inches(1.95), Inches(10.933), Inches(1.4))
    tf_title = title_box.text_frame
    tf_title.word_wrap = True
    p_title = tf_title.paragraphs[0]
    p_title.text = "Design and Implementation of SentinelAgent"
    p_title.font.name = FONT_HEADING
    p_title.font.size = Pt(28)
    p_title.font.bold = True
    p_title.font.color.rgb = COLOR_TEXT_WHITE
    p_title.alignment = PP_ALIGN.CENTER

    p_sub = tf_title.add_paragraph()
    p_sub.text = "An AI-Assisted Framework for Cybersecurity Incident Investigation\nand Human-Approved Response Simulation"
    p_sub.font.name = FONT_BODY
    p_sub.font.size = Pt(15)
    p_sub.font.color.rgb = COLOR_CYAN
    p_sub.alignment = PP_ALIGN.CENTER

    # Author 1: Pranav
    add_card(slide, Inches(1.2), Inches(3.65), Inches(3.45), Inches(2.15), COLOR_CARD_BG, COLOR_CYAN_DARK)
    tb_a1 = slide.shapes.add_textbox(Inches(1.35), Inches(3.75), Inches(3.15), Inches(1.95))
    tf_a1 = tb_a1.text_frame
    tf_a1.word_wrap = True
    tf_a1.margin_left = tf_a1.margin_right = tf_a1.margin_top = tf_a1.margin_bottom = 0
    p = tf_a1.paragraphs[0]
    p.text = "STUDENT PRESENTER & AUTHOR"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)
    p = tf_a1.add_paragraph()
    p.text = "Pranav Mahesh Palled"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(4)
    p = tf_a1.add_paragraph()
    p.text = "USN: 24u0237\nEmail: 24u0237@students.git.edu\nDept. of Computer Science & Engg."
    p.font.name = FONT_BODY
    p.font.size = Pt(9.5)
    p.font.color.rgb = COLOR_TEXT_BODY

    # Author 2: Omkar
    add_card(slide, Inches(4.94), Inches(3.65), Inches(3.45), Inches(2.15), COLOR_CARD_BG, COLOR_CYAN_DARK)
    tb_a2 = slide.shapes.add_textbox(Inches(5.09), Inches(3.75), Inches(3.15), Inches(1.95))
    tf_a2 = tb_a2.text_frame
    tf_a2.word_wrap = True
    tf_a2.margin_left = tf_a2.margin_right = tf_a2.margin_top = tf_a2.margin_bottom = 0
    p = tf_a2.paragraphs[0]
    p.text = "STUDENT CO-AUTHOR"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)
    p = tf_a2.add_paragraph()
    p.text = "Omkar Gurav"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(4)
    p = tf_a2.add_paragraph()
    p.text = "USN: 24u0309\nEmail: 24u0309@students.git.edu\nDept. of Computer Science & Engg."
    p.font.name = FONT_BODY
    p.font.size = Pt(9.5)
    p.font.color.rgb = COLOR_TEXT_BODY

    # Guide Card
    add_card(slide, Inches(8.68), Inches(3.65), Inches(3.45), Inches(2.15), COLOR_CARD_BG, COLOR_EMERALD)
    tb_g = slide.shapes.add_textbox(Inches(8.83), Inches(3.75), Inches(3.15), Inches(1.95))
    tf_g = tb_g.text_frame
    tf_g.word_wrap = True
    tf_g.margin_left = tf_g.margin_right = tf_g.margin_top = tf_g.margin_bottom = 0
    p = tf_g.paragraphs[0]
    p.text = "PROJECT GUIDE"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p.space_after = Pt(2)
    p = tf_g.add_paragraph()
    p.text = "Dr. Sanjeev S. Sannakki"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(4)
    p = tf_g.add_paragraph()
    p.text = "Professor\nDept. of Computer Science & Engg.\nKLS Gogte Institute of Technology"
    p.font.name = FONT_BODY
    p.font.size = Pt(9.5)
    p.font.color.rgb = COLOR_TEXT_BODY

    tb_bot = slide.shapes.add_textbox(Inches(1.2), Inches(6.12), Inches(10.933), Inches(0.35))
    tf_bot = tb_bot.text_frame
    p_bot = tf_bot.paragraphs[0]
    p_bot.text = "KLS GOGTE INSTITUTE OF TECHNOLOGY, BELAGAVI — 590008, KARNATAKA, INDIA"
    p_bot.font.name = FONT_HEADING
    p_bot.font.size = Pt(10)
    p_bot.font.bold = True
    p_bot.font.color.rgb = COLOR_TEXT_MUTED
    p_bot.alignment = PP_ALIGN.CENTER

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 1 - Title):\n"
        "Good morning session chairs, evaluators, and delegates. I am Pranav Mahesh Palled, presenting alongside my co-author Omkar Gurav, under the guidance of Dr. Sanjeev S. Sannakki from KLS Gogte Institute of Technology, Belagavi.\n"
        "Our accepted paper, Paper ID CSET201 in Track 02, presents SentinelAgent: an AI-assisted framework for cybersecurity incident investigation and human-approved response simulation.\n"
        "We address how Security Operations Centers can safely leverage generative AI for alert triaging while strictly preventing unconstrained system mutations through read-only tools, evidence provenance verification, Two-Person Integrity, and simulation-only containment.\n\n"
        "TIMING: ~35 seconds (Cumulative: 0:35)."
    ))

def build_slide_02_problem(prs):
    """Slide 2: Problem Statement & SOC Crisis (Qualitative, Rigorous & Defensible)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "The Operational Crisis in Modern Security Operations Centers",
               "Alert fatigue, investigation bottlenecks, and the dangerous dichotomy of autonomous response",
               "Track 02: Cybersecurity • Problem Context", 2)

    col_width = Inches(3.7)
    col_gap = Inches(0.31)
    top_pos = Inches(1.85)
    card_h = Inches(4.8)

    def populate_card(left, tag, title, bullets, tag_col):
        add_card(slide, left, top_pos, col_width, card_h, COLOR_CARD_BG, tag_col)
        tb = slide.shapes.add_textbox(left + Inches(0.28), top_pos + Inches(0.32), col_width - Inches(0.56), card_h - Inches(0.45))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = tag
        p.font.name = FONT_HEADING
        p.font.size = Pt(9.5)
        p.font.bold = True
        p.font.color.rgb = tag_col
        p.space_after = Pt(2)

        p = tf.add_paragraph()
        p.text = title
        p.font.name = FONT_HEADING
        p.font.size = Pt(14)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.space_after = Pt(8)

        for b_title, b_desc in bullets:
            pb = tf.add_paragraph()
            pb.text = "• " + b_title
            pb.font.name = FONT_HEADING
            pb.font.size = Pt(9.5)
            pb.font.bold = True
            pb.font.color.rgb = COLOR_CYAN
            pb.space_after = Pt(1)

            pbd = tf.add_paragraph()
            pbd.text = "   " + b_desc
            pbd.font.name = FONT_BODY
            pbd.font.size = Pt(9)
            pbd.font.color.rgb = COLOR_TEXT_BODY
            pbd.space_after = Pt(6)

    # Card 1: Telemetry Flood
    populate_card(
        Inches(0.8), "01. TELEMETRY VOLUME", "Enterprise Alert Fatigue Strain",
        [
            ("High-Volume Event Streams:", "Enterprise environments continuously generate massive volumes of authentication and security telemetry across multi-tier servers."),
            ("Alert Fatigue Strain:", "Overwhelming alert volume and high rates of non-critical events induce cognitive fatigue, obscuring stealthy or distributed intrusions."),
            ("Extended Investigation Latency:", "Manual triaging delays mean time to detect and contain active threats, extending attacker dwell time.")
        ],
        COLOR_CRIMSON
    )

    # Card 2: Manual Triaging Bottleneck
    populate_card(
        Inches(0.8) + col_width + col_gap, "02. TRIAGE BOTTLENECK", "Disparate Forensic Siloes",
        [
            ("Manual Multi-Source Pivot:", "Analysts manually query disparate databases, SSH authentication histories, IP reputation feeds, and user baselines."),
            ("Inconsistent Attack Timelines:", "Synthesizing timelines and incident hypotheses manually is repetitive and varies significantly across analyst shifts."),
            ("Taxonomy Mapping Complexity:", "Correlating low-level system logs to formal frameworks like MITRE ATT&CK requires time-consuming manual analysis.")
        ],
        COLOR_AMBER
    )

    # Card 3: Automation Risks
    populate_card(
        Inches(0.8) + (col_width + col_gap)*2, "03. AUTOMATION RISKS", "The Autonomous AI Dilemma",
        [
            ("Unvalidated System Mutations:", "Granting LLMs write permissions to firewalls or routing tables creates severe operational hazards from ungrounded decisions."),
            ("Indirect Prompt Injection:", "Adversaries can manipulate agent behavior by embedding malicious instructions within usernames or telemetry payloads."),
            ("Balancing Safety & Reasoning:", "Rule-based playbooks lack semantic flexibility, while unconstrained autonomous agents lack deterministic safety bounds.")
        ],
        COLOR_CYAN
    )

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 2 - Operational Crisis):\n"
        "Modern Security Operations Centers face three compounding challenges.\n"
        "First is telemetry volume: enterprise networks ingest continuous authentication streams, where high alert volume causes severe cognitive fatigue that obscures genuine intrusions.\n"
        "Second is the triaging bottleneck: analysts must manually correlate authentication logs, user baselines, and threat intelligence, leading to inconsistent timelines and subjective taxonomy mapping.\n"
        "Third is the automation dilemma: rigid playbooks lack semantic reasoning, while unconstrained autonomous AI agents risk taking down critical systems through hallucinated firewall modifications or indirect prompt injection in logs.\n"
        "SentinelAgent is designed to address this dichotomy.\n\n"
        "TIMING: ~40 seconds (Cumulative: 1:15)."
    ))

def build_slide_03_gap_objectives(prs):
    """Slide 3: Research Gap & Architectural Objectives"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Research Gap & Architectural Objectives",
               "Addressing critical vulnerabilities in existing AI-assisted security automation",
               "Track 02: Research Gap & Contributions", 3)

    col_w = Inches(5.7)
    row_h = Inches(1.08)
    row_gap = Inches(0.14)
    top_base = Inches(1.85)

    shortcomings = [
        ("Unconstrained Agent Execution", "Frameworks granting LLMs direct shell access or firewall API keys create severe risks of ungrounded system mutations.", COLOR_CRIMSON),
        ("Hallucinated Citations & Entity Drift", "Standard LLM agents may cite unverified IP addresses, non-existent usernames, or misattributed timestamps without database ground truth.", COLOR_CRIMSON),
        ("Single-Operator Vulnerability", "Systems permitting a single compromised account or automated script to trigger containment actions risk high-impact operational disruptions.", COLOR_AMBER),
        ("Mutable Audit Trails", "Investigation logs stored in standard mutable tables can be altered, truncated, or dropped during security compromises.", COLOR_AMBER)
    ]

    solutions = [
        ("Constrained Read-Only Investigation", "Zero state-mutating tools exposed to the agent. AI-assisted investigation operates with 4 read-only query tools capped at a strict 5-round ceiling.", COLOR_EMERALD),
        ("Server-Authoritative Provenance Barrier", "The backend maintains an AuthorizedProvenanceSet, validating citations against canonically retrieved database records and reducing unsupported references.", COLOR_CYAN),
        ("Two-Person Integrity & Digest Locking", "Mandatory separation of duties: Proposer ID != Approver ID (HTTP 403 enforcement). Parameters are locked via SHA-256 payload digests.", COLOR_CYAN),
        ("Trigger-Protected Audit & Simulation Confinement", "Responses execute strictly in simulated_blocklist_entries (zero OS impact). Audit logs enforce SQL-level UPDATE/DELETE blocking triggers.", COLOR_EMERALD)
    ]

    for i in range(4):
        y = top_base + i * (row_h + row_gap)

        add_card(slide, Inches(0.8), y, col_w, row_h, COLOR_CARD_BG, shortcomings[i][2], 1)
        tb = slide.shapes.add_textbox(Inches(0.95), y + Inches(0.08), col_w - Inches(0.3), row_h - Inches(0.16))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.text = f"GAP {i+1}: " + shortcomings[i][0].upper()
        p.font.name = FONT_HEADING
        p.font.size = Pt(9.5)
        p.font.bold = True
        p.font.color.rgb = shortcomings[i][2]
        p.space_after = Pt(2)
        p = tf.add_paragraph()
        p.text = shortcomings[i][1]
        p.font.name = FONT_BODY
        p.font.size = Pt(8.8)
        p.font.color.rgb = COLOR_TEXT_BODY

        add_card(slide, Inches(6.833), y, col_w, row_h, COLOR_CARD_BG, solutions[i][2], 1)
        tbr = slide.shapes.add_textbox(Inches(6.983), y + Inches(0.08), col_w - Inches(0.3), row_h - Inches(0.16))
        tfr = tbr.text_frame
        tfr.word_wrap = True
        tfr.margin_left = tfr.margin_right = tfr.margin_top = tfr.margin_bottom = 0
        pr = tfr.paragraphs[0]
        pr.text = f"SENTINELAGENT PILLAR {i+1}: " + solutions[i][0].upper()
        pr.font.name = FONT_HEADING
        pr.font.size = Pt(9.5)
        pr.font.bold = True
        pr.font.color.rgb = solutions[i][2]
        pr.space_after = Pt(2)
        pr = tfr.add_paragraph()
        pr.text = solutions[i][1]
        pr.font.name = FONT_BODY
        pr.font.size = Pt(8.8)
        pr.font.color.rgb = COLOR_TEXT_BODY

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 3 - Research Gap & Objectives):\n"
        "We address four fundamental gaps in current security automation.\n"
        "First, unconstrained execution: SentinelAgent restricts the agent to 4 read-only query tools with a hard 5-round ceiling.\n"
        "Second, evidence hallucination: our server-authoritative AuthorizedProvenanceSet verifies citations against canonically retrieved database records, reducing unsupported references.\n"
        "Third, single-operator risk: we enforce Two-Person Integrity where proposer and approver identities must differ, protected by SHA-256 parameter digest locking.\n"
        "Fourth, mutable audit trails: containment executes strictly in a simulation ledger, while PostgreSQL triggers protect forensic logs against runtime modification.\n\n"
        "TIMING: ~40 seconds (Cumulative: 1:55)."
    ))

def build_slide_04_architecture(prs):
    """Slide 4: System Architecture (Clearly Distinguished Docker Services vs External Gemini Cloud)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "System Architecture & Network Topology",
               "Decoupled architecture across six Docker services and five Docker bridge networks: three internal, one ingress and one egress",
               "Core Architecture • Figure 1", 4)

    # --- EXTERNAL CLOUD PROVIDER CARD (OUTSIDE LOCAL DOCKER ENVIRONMENT BOUNDARY) ---
    ext_left = Inches(0.8)
    ext_top = Inches(1.80)
    ext_w = Inches(7.0)
    ext_h = Inches(0.88)
    add_card(slide, ext_left, ext_top, ext_w, ext_h, RGBColor(28, 20, 48), COLOR_PURPLE, 1.5)

    # Small badge pill inside external provider card: EXTERNAL SERVICE — NOT A DOCKER CONTAINER
    badge_w = Inches(3.25)
    badge_h = Inches(0.24)
    badge_box = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, ext_left + ext_w - badge_w - Inches(0.15), ext_top + Inches(0.1), badge_w, badge_h)
    badge_box.fill.solid()
    badge_box.fill.fore_color.rgb = RGBColor(46, 26, 78)
    badge_box.line.color.rgb = COLOR_PURPLE
    badge_box.line.width = Pt(1)
    tf_badge = badge_box.text_frame
    tf_badge.margin_left = tf_badge.margin_right = tf_badge.margin_top = tf_badge.margin_bottom = 0
    tf_badge.vertical_anchor = MSO_ANCHOR.MIDDLE
    pb = tf_badge.paragraphs[0]
    pb.text = "EXTERNAL SERVICE — NOT A DOCKER CONTAINER"
    pb.font.name = FONT_HEADING
    pb.font.size = Pt(7.0)
    pb.font.bold = True
    pb.font.color.rgb = COLOR_PURPLE
    pb.alignment = PP_ALIGN.CENTER

    tb_ext = slide.shapes.add_textbox(ext_left + Inches(0.15), ext_top + Inches(0.08), ext_w - Inches(0.3), ext_h - Inches(0.14))
    tf_ext = tb_ext.text_frame
    tf_ext.word_wrap = True
    tf_ext.margin_left = tf_ext.margin_right = tf_ext.margin_top = tf_ext.margin_bottom = 0
    pe = tf_ext.paragraphs[0]
    pe.text = "EXTERNAL PROVIDER: Google Gemini API"
    pe.font.name = FONT_HEADING
    pe.font.size = Pt(9.8)
    pe.font.bold = True
    pe.font.color.rgb = COLOR_PURPLE
    pe = tf_ext.add_paragraph()
    pe.text = "External Cloud Model • Invoked via Dedicated Egress Bridge • Zero Direct SQL Access • Zero Docker Host Privileges"
    pe.font.name = FONT_BODY
    pe.font.size = Pt(7.8)
    pe.font.color.rgb = COLOR_TEXT_BODY
    pe.space_before = Pt(3)

    # --- DIRECTIONAL EGRESS CONNECTOR (CROSSING BOUNDARY TO EXTERNAL GEMINI) ---
    # Connector line from Local Docker Environment up to External Gemini API
    conn_x = ext_left + Inches(5.6)
    conn_top_y = ext_top + ext_h
    conn_bot_y = Inches(3.04)
    conn = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, conn_x, conn_bot_y, conn_x, conn_top_y + Inches(0.04))
    conn.line.color.rgb = COLOR_PURPLE
    conn.line.width = Pt(1.75)
    # Arrowhead pointing up into External Gemini API
    arr_up = slide.shapes.add_textbox(conn_x - Inches(0.12), conn_top_y - Inches(0.03), Inches(0.24), Inches(0.2))
    tfa = arr_up.text_frame
    tfa.margin_left = tfa.margin_right = tfa.margin_top = tfa.margin_bottom = 0
    pa = tfa.paragraphs[0]
    pa.text = "▲"
    pa.font.name = FONT_HEADING
    pa.font.size = Pt(9.0)
    pa.font.bold = True
    pa.font.color.rgb = COLOR_PURPLE
    pa.alignment = PP_ALIGN.CENTER

    tb_egress = slide.shapes.add_textbox(ext_left + Inches(1.4), ext_top + ext_h + Inches(0.06), Inches(4.1), Inches(0.24))
    tfe = tb_egress.text_frame
    tfe.margin_left = tfe.margin_right = tfe.margin_top = tfe.margin_bottom = 0
    pfe = tfe.paragraphs[0]
    pfe.text = "Outbound Egress Bridge (API & Worker REST Calls) ──▶"
    pfe.font.name = FONT_MONO
    pfe.font.size = Pt(7.4)
    pfe.font.bold = True
    pfe.font.color.rgb = COLOR_PURPLE
    pfe.alignment = PP_ALIGN.RIGHT

    # --- LEFT CONTAINER CARD: LOCAL DOCKER ENVIRONMENT (SIX DOCKER SERVICES ONLY) ---
    diag_left = Inches(0.8)
    diag_top = Inches(3.04)
    diag_w = Inches(7.0)
    diag_h = Inches(3.71)
    add_card(slide, diag_left, diag_top, diag_w, diag_h, COLOR_DIAGRAM_BG, COLOR_CYAN_DARK, 1.5)

    # Diagram Title Bar inside container
    tb_dtitle = slide.shapes.add_textbox(diag_left + Inches(0.15), diag_top + Inches(0.06), diag_w - Inches(0.3), Inches(0.24))
    tfd = tb_dtitle.text_frame
    tfd.margin_left = tfd.margin_top = tfd.margin_right = tfd.margin_bottom = 0
    pd = tfd.paragraphs[0]
    pd.text = "LOCAL DOCKER ENVIRONMENT (SIX DOCKER SERVICES • FIVE NETWORKS)"
    pd.font.name = FONT_HEADING
    pd.font.size = Pt(8.2)
    pd.font.bold = True
    pd.font.color.rgb = COLOR_CYAN

    # --- NATIVE BOXES INSIDE LOCAL DOCKER ENVIRONMENT ---
    # Service 1: Ingress & Frontend SPA (Top-Left)
    add_card(slide, diag_left + Inches(0.25), diag_top + Inches(0.34), Inches(3.25), Inches(0.62), COLOR_CARD_BG, COLOR_CYAN, 1)
    tb = slide.shapes.add_textbox(diag_left + Inches(0.35), diag_top + Inches(0.38), Inches(3.05), Inches(0.54))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = "[1] sentinel-frontend (Nginx & React 19)"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.8)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p = tf.add_paragraph()
    p.text = "Port 8080 • Ingress Bridge • Reverse Proxy • SOC Dashboard"
    p.font.name = FONT_BODY
    p.font.size = Pt(7.3)
    p.font.color.rgb = COLOR_CYAN

    # Egress Bridge Path indicator inside Docker box (Top-Right, linking [2]/[3] up to External connector)
    tb_egress_in = slide.shapes.add_textbox(diag_left + Inches(3.65), diag_top + Inches(0.38), Inches(3.1), Inches(0.54))
    tfei = tb_egress_in.text_frame
    tfei.word_wrap = True
    tfei.margin_left = tfei.margin_right = tfei.margin_top = tfei.margin_bottom = 0
    pei = tfei.paragraphs[0]
    pei.text = "▲ Dedicated Egress Bridge Path"
    pei.font.name = FONT_MONO
    pei.font.size = Pt(7.4)
    pei.font.bold = True
    pei.font.color.rgb = COLOR_PURPLE
    pei = tfei.add_paragraph()
    pei.text = "API & worker services access outbound connectivity\nthrough a dedicated egress bridge."
    pei.font.name = FONT_BODY
    pei.font.size = Pt(7.2)
    pei.font.color.rgb = COLOR_TEXT_MUTED

    # Connecting Flow Arrow Badge (Ingress to App)
    tb_flow1 = slide.shapes.add_textbox(diag_left + Inches(0.25), diag_top + Inches(0.98), Inches(3.5), Inches(0.20))
    tff1 = tb_flow1.text_frame
    tff1.margin_left = tff1.margin_right = tff1.margin_top = tff1.margin_bottom = 0
    pf1 = tff1.paragraphs[0]
    pf1.text = "▼ Ingress HTTPS / REST Traffic"
    pf1.font.name = FONT_MONO
    pf1.font.size = Pt(7.4)
    pf1.font.color.rgb = COLOR_TEXT_DIM

    # Service 2: FastAPI Backend Core
    add_card(slide, diag_left + Inches(0.25), diag_top + Inches(1.18), Inches(3.15), Inches(1.04), COLOR_CARD_BG, COLOR_CYAN, 1)
    tb = slide.shapes.add_textbox(diag_left + Inches(0.35), diag_top + Inches(1.22), Inches(2.95), Inches(0.96))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = "[2] sentinel-backend (FastAPI Core)"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.8)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p = tf.add_paragraph()
    p.text = "• Ingestion Pipeline & Sliding Window (R^6)\n• Detection Engine & AI Investigation Logic\n• Provenance Barrier & Two-Person Auth API\n• Dual-homed: frontend, db & egress networks"
    p.font.name = FONT_BODY
    p.font.size = Pt(7.3)
    p.font.color.rgb = COLOR_TEXT_BODY

    # Service 3: Response Worker
    add_card(slide, diag_left + Inches(3.6), diag_top + Inches(1.18), Inches(3.15), Inches(1.04), COLOR_CARD_BG, COLOR_EMERALD, 1)
    tb = slide.shapes.add_textbox(diag_left + Inches(3.7), diag_top + Inches(1.22), Inches(2.95), Inches(0.96))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = "[3] sentinel-worker (Response Orchestrator)"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.8)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p = tf.add_paragraph()
    p.text = "• Asynchronous Outbox Event Consumer\n• Simulation Ledger Commits (Zero Host OS Impact)\n• Synthetic Verification Probe Generator\n• Connected to db and egress bridge networks"
    p.font.name = FONT_BODY
    p.font.size = Pt(7.3)
    p.font.color.rgb = COLOR_TEXT_BODY

    # Flow Arrow Badge (App to DB)
    tb_flow2 = slide.shapes.add_textbox(diag_left + Inches(0.25), diag_top + Inches(2.24), Inches(6.5), Inches(0.20))
    tff2 = tb_flow2.text_frame
    tff2.margin_left = tff2.margin_right = tff2.margin_top = tff2.margin_bottom = 0
    pf2 = tff2.paragraphs[0]
    pf2.text = "▼ SQL Transactions (SELECT / INSERT / UPDATE - ZERO DELETE)  [internal: true]"
    pf2.font.name = FONT_MONO
    pf2.font.size = Pt(7.4)
    pf2.font.color.rgb = COLOR_TEXT_DIM

    # Service 4: PostgreSQL Database
    add_card(slide, diag_left + Inches(0.25), diag_top + Inches(2.45), Inches(4.3), Inches(1.14), COLOR_CARD_BG, COLOR_EMERALD, 1.5)
    tb = slide.shapes.add_textbox(diag_left + Inches(0.35), diag_top + Inches(2.50), Inches(4.1), Inches(1.05))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = "[4] sentinel-db (PostgreSQL 18.6 Database)"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.0)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p = tf.add_paragraph()
    p.text = "• 16 Domain Tables (telemetry, incidents, simulated ledger, audit)\n• sentinel_app_role: Strictly ZERO DELETE on Application Tables\n• BEFORE UPDATE/DELETE Triggers for Runtime Forensic Protection\n• sentinel_db_network: Internal Network (ZERO Internet Routing)"
    p.font.name = FONT_BODY
    p.font.size = Pt(7.3)
    p.font.color.rgb = COLOR_TEXT_BODY

    # Service 5: Migration Runner
    add_card(slide, diag_left + Inches(4.7), diag_top + Inches(2.45), Inches(2.05), Inches(0.54), COLOR_CARD_BG, COLOR_CARD_BORDER, 1)
    tb = slide.shapes.add_textbox(diag_left + Inches(4.78), diag_top + Inches(2.48), Inches(1.9), Inches(0.48))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = "[5] sentinel-migration"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.2)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_MUTED
    p = tf.add_paragraph()
    p.text = "Alembic Version Runner • Init"
    p.font.name = FONT_BODY
    p.font.size = Pt(7.1)
    p.font.color.rgb = COLOR_TEXT_DIM

    # Service 6: Test Runner
    add_card(slide, diag_left + Inches(4.7), diag_top + Inches(3.05), Inches(2.05), Inches(0.54), COLOR_CARD_BG, COLOR_CARD_BORDER, 1)
    tb = slide.shapes.add_textbox(diag_left + Inches(4.78), diag_top + Inches(3.08), Inches(1.9), Inches(0.48))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = "[6] sentinel-testrunner"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.2)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_MUTED
    p = tf.add_paragraph()
    p.text = "Automated Test Harness • Isolated"
    p.font.name = FONT_BODY
    p.font.size = Pt(7.1)
    p.font.color.rgb = COLOR_TEXT_DIM

    # --- RIGHT SIDE: 3 STRUCTURED BREAKDOWN CARDS ---
    right_x = Inches(8.0)
    right_w = Inches(4.533)
    card_h = Inches(1.48)
    gap = Inches(0.18)

    cards_data = [
        ("NETWORK SEGMENTATION & TOPOLOGY", "Six Docker Services Across Five Networks", [
            ("Three Internal Subnets:", "Database, frontend proxy, and test networks configured with internal: true, preventing internet routing."),
            ("Ingress & Egress:", "One network handles ingress traffic to the reverse proxy; one dedicated egress bridge provides outbound connectivity for API and worker services.")
        ], COLOR_CYAN),

        ("DATA LAYER & LEAST PRIVILEGE", "PostgreSQL 18.6 with 16 Domain Tables", [
            ("Restricted App Role:", "Dedicated sentinel_app_role granted zero DELETE privileges on application tables."),
            ("Zero SQL Agent Access:", "AI agent cannot query DB directly; all data access is mediated through validated read-only REST endpoints.")
        ], COLOR_EMERALD),

        ("CONTROLLED COGNITIVE PIPELINE", "FastAPI Core & Response Worker", [
            ("Asynchronous Pipeline:", "Ingestion -> 1-Min Sliding Window -> Dual Threat Detection -> AI Incident Escalation."),
            ("Simulation & Audit:", "Approved containment dispatches to worker, writing to simulation ledger with trigger-protected audit logging.")
        ], COLOR_PURPLE)
    ]

    for idx, (tag, title, bullets, col) in enumerate(cards_data):
        y = Inches(1.85) + idx * (card_h + gap)
        add_card(slide, right_x, y, right_w, card_h, COLOR_CARD_BG, col, 1)
        tb = slide.shapes.add_textbox(right_x + Inches(0.15), y + Inches(0.1), right_w - Inches(0.3), card_h - Inches(0.2))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = tag
        p.font.name = FONT_HEADING
        p.font.size = Pt(8.5)
        p.font.bold = True
        p.font.color.rgb = col
        p.space_after = Pt(1)

        p = tf.add_paragraph()
        p.text = title
        p.font.name = FONT_HEADING
        p.font.size = Pt(11)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.space_after = Pt(4)

        for b_head, b_body in bullets:
            pb = tf.add_paragraph()
            pb.text = "• " + b_head + " " + b_body
            pb.font.name = FONT_BODY
            pb.font.size = Pt(8.5)
            pb.font.color.rgb = COLOR_TEXT_BODY
            pb.space_after = Pt(2)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 4 - System Architecture):\n"
        "Slide 4 illustrates SentinelAgent's architecture across six Docker services and five Docker bridge networks: three internal, one ingress, and one egress.\n"
        "Nginx handles public ingress on port 8080. The database, frontend proxy, and test networks are strictly internal with no internet routing.\n"
        "API and worker services access outbound connectivity through a dedicated egress bridge.\n"
        "Importantly, Google Gemini functions as an external cloud model provider, not a local container. The investigation logic resides in our backend, and the AI model has zero direct SQL connection to PostgreSQL, querying exclusively through validated REST endpoints.\n\n"
        "TIMING: ~45 seconds (Cumulative: 2:40)."
    ))

def build_slide_05_feature_pipeline(prs):
    """Slide 5: Telemetry Ingestion & Sliding-Window Feature Engineering"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Telemetry Ingestion & Sliding-Window Feature Engineering",
               "Capturing authentication dynamics over 1-minute UTC windows using 6 behavioral features",
               "Threat Detection • Feature Pipeline", 5)

    # Top Card: RFC 5737 Safety Banner
    add_card(slide, Inches(0.8), Inches(1.85), Inches(11.733), Inches(0.9), COLOR_CARD_BG, COLOR_CYAN)
    tb_top = slide.shapes.add_textbox(Inches(0.95), Inches(1.92), Inches(11.4), Inches(0.75))
    tft = tb_top.text_frame
    tft.word_wrap = True
    tft.margin_left = tft.margin_right = tft.margin_top = tft.margin_bottom = 0
    p = tft.paragraphs[0]
    p.text = "SYNTHETIC TELEMETRY & RFC 5737 TEST-NET CONFINEMENT"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)

    p = tft.add_paragraph()
    p.text = "• Synthetic SSH events match SentinelAgent's implemented event schema: timestamp, source IP, username, auth status, session duration.\n• Source IPs drawn strictly from RFC 5737 documentation-reserved IPv4 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) for safe evaluation without routable internet traffic."
    p.font.name = FONT_BODY
    p.font.size = Pt(8.8)
    p.font.color.rgb = COLOR_TEXT_BODY

    # Middle 6 Feature Cards (Grid 3x2)
    features = [
        ("Feature 1: total_attempts", "N_total", "Total authentication requests received from source IP within 60s sliding window.", COLOR_CYAN),
        ("Feature 2: failed_login_count", "N_fail", "Count of rejected logins (bad passwords, unknown users). Primary volumetric signal.", COLOR_CRIMSON),
        ("Feature 3: successful_login_count", "N_succ", "Count of successfully authenticated sessions from the IP within the window.", COLOR_EMERALD),
        ("Feature 4: distinct_usernames", "U_dist", "Cardinality of distinct usernames targeted. Essential for detecting account spraying.", COLOR_AMBER),
        ("Feature 5: failure_ratio", "R_fail = N_fail / N_total", "Normalized proportion of failed attempts to total traffic, revealing attack density.", COLOR_PURPLE),
        ("Feature 6: success_after_failures", "S_af ∈ {0, 1}", "Binary flag: 1 if ≥1 failure occurred followed by a successful login (compromise).", COLOR_CRIMSON)
    ]

    card_w = Inches(3.75)
    card_h = Inches(1.6)
    gap_x = Inches(0.24)
    gap_y = Inches(0.18)
    base_y = Inches(2.95)

    for idx, (ftitle, fmath, fdesc, fcol) in enumerate(features):
        r = idx // 3
        c = idx % 3
        x = Inches(0.8) + c * (card_w + gap_x)
        y = base_y + r * (card_h + gap_y)

        add_card(slide, x, y, card_w, card_h, COLOR_CARD_BG, fcol, 1)
        tb = slide.shapes.add_textbox(x + Inches(0.15), y + Inches(0.1), card_w - Inches(0.3), card_h - Inches(0.2))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = ftitle
        p.font.name = FONT_HEADING
        p.font.size = Pt(10)
        p.font.bold = True
        p.font.color.rgb = fcol
        p.space_after = Pt(1)

        p = tf.add_paragraph()
        p.text = fmath
        p.font.name = FONT_MONO
        p.font.size = Pt(9.5)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.space_after = Pt(3)

        p = tf.add_paragraph()
        p.text = fdesc
        p.font.name = FONT_BODY
        p.font.size = Pt(8.5)
        p.font.color.rgb = COLOR_TEXT_BODY

    # Bottom Formula Card
    add_card(slide, Inches(0.8), Inches(6.45), Inches(11.733), Inches(0.32), RGBColor(15, 23, 42), COLOR_CYAN_DARK)
    tb_b = slide.shapes.add_textbox(Inches(0.9), Inches(6.47), Inches(11.533), Inches(0.28))
    tfb = tb_b.text_frame
    tfb.margin_left = tfb.margin_right = tfb.margin_top = tfb.margin_bottom = 0
    pb = tfb.paragraphs[0]
    pb.text = "Mathematical Feature Representation: X = [N_total,  N_fail,  N_succ,  U_dist,  R_fail,  S_af]  ∈  R^6"
    pb.font.name = FONT_MONO
    pb.font.size = Pt(10)
    pb.font.bold = True
    pb.font.color.rgb = COLOR_CYAN
    pb.alignment = PP_ALIGN.CENTER

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 5 - Telemetry Ingestion & Feature Engineering):\n"
        "Our telemetry pipeline evaluates synthetic SSH events conforming to SentinelAgent's implemented event schema. Source IP addresses were selected exclusively from RFC 5737 TEST-NET documentation-reserved ranges to ensure safe evaluation without routable internet traffic.\n"
        "Events are aggregated into 1-minute UTC sliding windows per source IP.\n"
        "From each window, we extract a 6-dimensional behavioral feature vector: total attempts, failed logins, successful logins, distinct targeted usernames, failure ratio, and a binary flag detecting success following failures.\n"
        "This compact representation captures volumetric brute-force bursts and distributed account spraying.\n\n"
        "TIMING: ~40 seconds (Cumulative: 3:20)."
    ))

def build_slide_06_detection_engine(prs):
    """Slide 6: Dual Threat Detection Engine (Rules + Isolation Forest - Defensible Claims)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Dual Threat Detection Engine: Rules + Isolation Forest",
               "Hybrid pipeline combining deterministic tripwires with unsupervised anomaly scoring",
               "Threat Detection • Engine Architecture", 6)

    card_w = Inches(5.7)
    card_h = Inches(4.8)
    top_pos = Inches(1.85)

    # Left: Rule Engine
    add_card(slide, Inches(0.8), top_pos, card_w, card_h, COLOR_CARD_BG, COLOR_AMBER)
    tb_l = slide.shapes.add_textbox(Inches(1.08), top_pos + Inches(0.32), card_w - Inches(0.56), card_h - Inches(0.45))
    tfl = tb_l.text_frame
    tfl.word_wrap = True
    tfl.margin_left = tfl.margin_right = tfl.margin_top = tfl.margin_bottom = 0

    p = tfl.paragraphs[0]
    p.text = "ENGINE 1: DETERMINISTIC RULES"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_AMBER
    p.space_after = Pt(2)

    p = tfl.add_paragraph()
    p.text = "Configured Behavioural Signatures"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(8)

    rule_bullets = [
        ("Volumetric Breach Condition:", "Detects 5 or more failed login attempts within a 60-second sliding window (N_fail ≥ 5), capturing automated dictionary attacks."),
        ("Distributed Account Spray:", "Detects 3 or more distinct usernames targeted with at least 3 failed attempts (U_dist ≥ 3 and N_fail ≥ 3), identifying horizontal spray attempts across administrative accounts."),
        ("Compromise Detection:", "Flags incidents when success_after_failures == 1 following prior failed attempts within the window, indicating potential account compromise."),
        ("Deterministic Evaluation:", "Executes configured tripwires with consistent, reproducible behavior across all ingested sliding-window records.")
    ]
    for b_head, b_desc in rule_bullets:
        pb = tfl.add_paragraph()
        pb.text = "• " + b_head
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfl.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.8)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(5)

    # Right: Isolation Forest
    add_card(slide, Inches(6.833), top_pos, card_w, card_h, COLOR_CARD_BG, COLOR_CYAN)
    tb_r = slide.shapes.add_textbox(Inches(7.113), top_pos + Inches(0.32), card_w - Inches(0.56), card_h - Inches(0.45))
    tfr = tb_r.text_frame
    tfr.word_wrap = True
    tfr.margin_left = tfr.margin_right = tfr.margin_top = tfr.margin_bottom = 0

    p = tfr.paragraphs[0]
    p.text = "ENGINE 2: UNSUPERVISED ISOLATION FOREST"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)

    p = tfr.add_paragraph()
    p.text = "Statistical Anomaly Scoring in R^6"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(8)

    if_bullets = [
        ("Hyperparameter Tuning:", "Configured with n_estimators = 100 base isolation trees and random_state = 42 for deterministic reproducibility."),
        ("Configured Quantile Target:", "default_target_fpr = 0.05 is the configured quantile/threshold target, not an independently measured empirical false-positive rate."),
        ("Path Length Anomaly Formula:", "s(x, n) = 2^(- E(h(x)) / c(n))\nwhere E(h(x)) is average path depth across 100 trees, and c(n) is the average depth of unsuccessful search in a BST."),
        ("Complementary Outlier Flagging:", "Flags anomalous feature patterns and unusual traffic distributions that do not meet rigid deterministic threshold criteria.")
    ]
    for b_head, b_desc in if_bullets:
        pb = tfr.add_paragraph()
        pb.text = "• " + b_head
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfr.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.8)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(5)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 6 - Dual Threat Detection Engine):\n"
        "We combine two complementary detection engines.\n"
        "On the left, deterministic rules evaluate configured behavioural conditions: five or more failed logins in 60 seconds, three distinct usernames with at least three failures, or success following prior failures.\n"
        "On the right, an unsupervised Isolation Forest isolates anomalies across the 6-dimensional feature space using 100 trees and a fixed seed of 42.\n"
        "Crucially, default_target_fpr equals 0.05 is the configured quantile threshold target, not an independently measured empirical false-positive rate. It flags statistical outliers that evade rigid threshold boundaries.\n\n"
        "TIMING: ~45 seconds (Cumulative: 4:05)."
    ))

def build_slide_07_ai_investigation(prs):
    """Slide 7: AI-Assisted Investigation Agent"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "AI-Assisted Investigation Agent: Constrained Two-Phase Lifecycle",
               "Google Gemini 3.5 Flash-Lite integrated with 4 read-only tools and server-authoritative MITRE mapping",
               "AI Investigation • Agent Architecture", 7)

    col_w = Inches(5.7)
    card_h = Inches(4.8)
    top_pos = Inches(1.85)

    # Left: Phase A
    add_card(slide, Inches(0.8), top_pos, col_w, card_h, COLOR_CARD_BG, COLOR_PURPLE)
    tb_a = slide.shapes.add_textbox(Inches(1.08), top_pos + Inches(0.32), col_w - Inches(0.56), card_h - Inches(0.45))
    tfa = tb_a.text_frame
    tfa.word_wrap = True
    tfa.margin_left = tfa.margin_right = tfa.margin_top = tfa.margin_bottom = 0

    p = tfa.paragraphs[0]
    p.text = "PHASE A: TOOL-AUGMENTED DISCOVERY"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_PURPLE
    p.space_after = Pt(2)

    p = tfa.add_paragraph()
    p.text = "Strict Read-Only Investigation Bounds"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(8)

    a_bullets = [
        ("Strict 5-Round Loop Ceiling:", "Hard architectural ceiling of at most 5 iterative tool turns prevents runaway API token consumption and reasoning loops."),
        ("4 Constrained Read-Only Tools:", "1. fetch_incident_details(incident_id)\n2. query_ip_telemetry(ip_address)\n3. get_user_authentication_history(username)\n4. lookup_threat_intel(indicator)"),
        ("Zero State Mutability:", "Agent is completely isolated from DB writes, OS shell commands, and firewall configurations. It can observe telemetry but cannot mutate system state.")
    ]
    for b_head, b_desc in a_bullets:
        pb = tfa.add_paragraph()
        pb.text = "• " + b_head
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfa.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.8)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(6)

    # Right: Phase B
    add_card(slide, Inches(6.833), top_pos, col_w, card_h, COLOR_CARD_BG, COLOR_CYAN)
    tb_b = slide.shapes.add_textbox(Inches(7.113), top_pos + Inches(0.32), col_w - Inches(0.56), card_h - Inches(0.45))
    tfb = tb_b.text_frame
    tfb.word_wrap = True
    tfb.margin_left = tfb.margin_right = tfb.margin_top = tfb.margin_bottom = 0

    p = tfb.paragraphs[0]
    p.text = "PHASE B: STRUCTURED SYNTHESIS & MITRE v20.1"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)

    p = tfb.add_paragraph()
    p.text = "Server-Authoritative Threat Taxonomy"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(8)

    b_bullets = [
        ("Deterministic JSON Schema Dossier:", "Generates structured incident dossier: executive summary, root cause hypothesis, severity rating, and recommended containment."),
        ("MITRE ATT&CK v20.1 Verification:", "Aligned with MITRE Enterprise Matrix v20.1 (October 2026). The LLM proposes candidate technique IDs (e.g., T1110.001 Password Guessing, T1110.003 Password Spraying)."),
        ("Server-Side Validation Gate:", "Backend strictly validates every proposed technique ID against an authoritative internal catalog before persisting to the incident record."),
        ("Hallucination Mitigation:", "Invented ATT&CK codes or invalid sub-techniques are rejected by backend validation logic.")
    ]
    for b_head, b_desc in b_bullets:
        pb = tfb.add_paragraph()
        pb.text = "• " + b_head
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfb.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.8)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(5)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 7 - AI Investigation Agent):\n"
        "When an incident is created, our AI investigation agent executes a decoupled two-phase workflow.\n"
        "In Phase A, the agent conducts evidence discovery using 4 read-only tools: fetching incident details, querying IP telemetry, reviewing user history, and looking up threat intelligence. A hard ceiling of 5 iterations prevents runaway loops. The agent cannot modify system state.\n"
        "In Phase B, tool access is disabled, and the agent synthesizes findings into a structured JSON dossier. Proposed MITRE ATT&CK v20.1 technique IDs are strictly validated by the server before persisting.\n\n"
        "TIMING: ~45 seconds (Cumulative: 4:50)."
    ))

def build_slide_08_provenance_barrier(prs):
    """Slide 8: Evidence Provenance Barrier & Memory Quarantine"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Evidence Provenance Barrier & Memory Quarantine",
               "Validating entity citations against retrieved database records and isolating historical memory context",
               "Agent Security • Trust Boundaries", 8)

    col_w = Inches(5.7)
    card_h = Inches(4.8)
    top_pos = Inches(1.85)

    # Left: AuthorizedProvenanceSet
    add_card(slide, Inches(0.8), top_pos, col_w, card_h, COLOR_CARD_BG, COLOR_CYAN)
    tb_l = slide.shapes.add_textbox(Inches(1.08), top_pos + Inches(0.32), col_w - Inches(0.56), card_h - Inches(0.45))
    tfl = tb_l.text_frame
    tfl.word_wrap = True
    tfl.margin_left = tfl.margin_right = tfl.margin_top = tfl.margin_bottom = 0

    p = tfl.paragraphs[0]
    p.text = "PROVENANCE BARRIER: AuthorizedProvenanceSet"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)

    p = tfl.add_paragraph()
    p.text = "Citation Validation Against Canonical Records"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(8)

    prov_bullets = [
        ("The Citation Hallucination Risk:", "Generative models can synthesize plausible IP addresses, usernames, or entity IDs not present in retrieved logs."),
        ("Session Ledger Tracking:", "During Phase A, backend records primary keys of retrieved database records: P_auth = {pk_1, pk_2, ..., pk_m}."),
        ("Server Verification Invariant:", "When Phase B outputs the dossier, backend validates:\n∀ entity e ∈ CitedEntities,  EntityPK(e) ∈ P_auth\nReduces unsupported evidence references by validating that cited entities match retrieved database records without claiming truth for every natural-language assertion."),
        ("Unsupported Reference Rejection:", "Any cited entity lacking an underlying primary key in P_auth is rejected as an unsupported reference.")
    ]
    for b_head, b_desc in prov_bullets:
        pb = tfl.add_paragraph()
        pb.text = "• " + b_head
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfl.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.8)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(5)

    # Right: Memory Quarantine
    add_card(slide, Inches(6.833), top_pos, col_w, card_h, COLOR_CARD_BG, COLOR_EMERALD)
    tb_r = slide.shapes.add_textbox(Inches(7.113), top_pos + Inches(0.32), col_w - Inches(0.56), card_h - Inches(0.45))
    tfr = tb_r.text_frame
    tfr.word_wrap = True
    tfr.margin_left = tfr.margin_right = tfr.margin_top = tfr.margin_bottom = 0

    p = tfr.paragraphs[0]
    p.text = "HINDSIGHT MEMORY QUARANTINE"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p.space_after = Pt(2)

    p = tfr.add_paragraph()
    p.text = "Untrusted Context Boundary"
    p.font.name = FONT_HEADING
    p.font.size = Pt(14)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(8)

    mem_bullets = [
        ("Optional Historical Context:", "Hindsight episodic memory stores past incident resolutions for reference; disabled by default in normal runtime."),
        ("Indirect Prompt Injection Risk:", "Attackers inject payloads inside usernames (e.g. 'admin; DROP TABLE'). If retrieved from memory, it could manipulate future agent reasoning."),
        ("Defensive XML Delimiters:", "When enabled, historical memory is enclosed in explicit untrusted-context delimiters: <untrusted_historical_context> ... </untrusted_historical_context>."),
        ("Instruction Grounding:", "Historical memory is enclosed in explicit untrusted-context delimiters and instructed to be treated as reference data, not as executable instructions.")
    ]
    for b_head, b_desc in mem_bullets:
        pb = tfr.add_paragraph()
        pb.text = "• " + b_head
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfr.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.8)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(5)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 8 - Evidence Provenance & Memory Quarantine):\n"
        "Slide 8 highlights our trust boundaries. Generative models can synthesize plausible but unverified entities.\n"
        "Our server-side AuthorizedProvenanceSet tracks database primary keys retrieved during Phase A tool execution. During synthesis, the backend validates that every cited entity corresponds to a retrieved database record, reducing unsupported references without claiming natural-language semantic truth.\n"
        "On the right, Hindsight episodic memory provides optional historical context, disabled by default during normal runtime. When enabled, historical memory is enclosed in explicit untrusted-context delimiters and instructed to be treated as reference data, not executable instructions.\n\n"
        "TIMING: ~45 seconds (Cumulative: 5:35)."
    ))

def build_slide_09_workflow(prs):
    """Slide 9: End-to-End Incident Lifecycle & Workflow (Clean Native PowerPoint Diagram)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "End-to-End Incident Lifecycle & Workflow Sequence",
               "11-stage pipeline tracing raw log ingestion through verification and trigger audit locking",
               "System Workflow • Figure 2", 9)

    flow_left = Inches(0.8)
    flow_top = Inches(1.85)
    flow_w = Inches(6.8)
    flow_h = Inches(4.8)
    add_card(slide, flow_left, flow_top, flow_w, flow_h, COLOR_DIAGRAM_BG, COLOR_CYAN_DARK, 1.5)

    def add_stage_box(x, y, w, h, stage_num, title, subtext, col):
        add_card(slide, x, y, w, h, COLOR_CARD_BG, col, 1)
        tb = slide.shapes.add_textbox(x + Inches(0.08), y + Inches(0.06), w - Inches(0.16), h - Inches(0.12))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.text = f"{stage_num}. {title}"
        p.font.name = FONT_HEADING
        p.font.size = Pt(8.8)
        p.font.bold = True
        p.font.color.rgb = col
        p.space_after = Pt(1)
        p = tf.add_paragraph()
        p.text = subtext
        p.font.name = FONT_BODY
        p.font.size = Pt(7.5)
        p.font.color.rgb = COLOR_TEXT_MUTED

    def add_h_arrow(x, y, text="→"):
        tb = slide.shapes.add_textbox(x, y, Inches(0.25), Inches(0.3))
        tf = tb.text_frame
        tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.text = text
        p.font.name = FONT_HEADING
        p.font.size = Pt(11)
        p.font.bold = True
        p.font.color.rgb = COLOR_CYAN
        p.alignment = PP_ALIGN.CENTER

    def add_tier_divider(y, text):
        tb = slide.shapes.add_textbox(flow_left + Inches(0.2), y, flow_w - Inches(0.4), Inches(0.22))
        tf = tb.text_frame
        tf.margin_left = tf.margin_top = tf.margin_right = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.text = text
        p.font.name = FONT_MONO
        p.font.size = Pt(7.8)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_DIM

    # --- TIER 1: INGESTION & DETECTION (Stages 1 to 4) ---
    add_tier_divider(flow_top + Inches(0.12), "TIER 1: TELEMETRY INGESTION & DETECTION")
    t1_y = flow_top + Inches(0.35)
    box_w = Inches(1.4)
    box_h = Inches(0.95)

    add_stage_box(flow_left + Inches(0.2), t1_y, box_w, box_h, "01", "Event Ingestion", "Raw SSH auth logs ingested to raw_logs", COLOR_CYAN)
    add_h_arrow(flow_left + Inches(1.63), t1_y + Inches(0.32))

    add_stage_box(flow_left + Inches(1.88), t1_y, box_w, box_h, "02", "Feature Pipeline", "1-min sliding window vector computed in R^6", COLOR_CYAN)
    add_h_arrow(flow_left + Inches(3.31), t1_y + Inches(0.32))

    add_stage_box(flow_left + Inches(3.56), t1_y, box_w, box_h, "03", "Threat Detection", "Rules & Isolation Forest anomaly alert", COLOR_AMBER)
    add_h_arrow(flow_left + Inches(4.99), t1_y + Inches(0.32))

    add_stage_box(flow_left + Inches(5.24), t1_y, box_w, box_h, "04", "Incident Creation", "Incident record created & status OPEN", COLOR_CRIMSON)

    # --- TIER 2: AI INVESTIGATION & GROUNDING (Stages 5 to 7) ---
    add_tier_divider(flow_top + Inches(1.48), "▼ TIER 2: AI-ASSISTED INVESTIGATION & PROVENANCE VALIDATION")
    t2_y = flow_top + Inches(1.72)
    box_w2 = Inches(1.9)

    add_stage_box(flow_left + Inches(0.2), t2_y, box_w2, box_h, "05", "AI Discovery (Phase A)", "Queries 4 read-only tools (ceiling ≤ 5 rounds)", COLOR_PURPLE)
    add_h_arrow(flow_left + Inches(2.15), t2_y + Inches(0.32))

    add_stage_box(flow_left + Inches(2.45), t2_y, box_w2, box_h, "06", "AI Synthesis (Phase B)", "Structured JSON dossier & MITRE v20.1", COLOR_PURPLE)
    add_h_arrow(flow_left + Inches(4.4), t2_y + Inches(0.32))

    add_stage_box(flow_left + Inches(4.7), t2_y, box_w2, box_h, "07", "Provenance Gate", "AuthorizedProvenanceSet database entity check", COLOR_CYAN)

    # --- TIER 3: GOVERNANCE, SIMULATION & AUDIT (Stages 8 to 11) ---
    add_tier_divider(flow_top + Inches(2.88), "▼ TIER 3: GOVERNANCE, SIMULATION & AUDIT SEALING")
    t3_y = flow_top + Inches(3.12)

    add_stage_box(flow_left + Inches(0.2), t3_y, box_w, box_h, "08", "Action Proposal", "SHA-256 parameter digest locked in DB", COLOR_CYAN)
    add_h_arrow(flow_left + Inches(1.63), t3_y + Inches(0.32))

    add_stage_box(flow_left + Inches(1.88), t3_y, box_w, box_h, "09", "Human Approval", "Two-Person Integrity (Proposer != Approver)", COLOR_EMERALD)
    add_h_arrow(flow_left + Inches(3.31), t3_y + Inches(0.32))

    add_stage_box(flow_left + Inches(3.56), t3_y, box_w, box_h, "10", "Simulation Execution", "Committed to simulated_blocklist_entries", COLOR_PURPLE)
    add_h_arrow(flow_left + Inches(4.99), t3_y + Inches(0.32))

    add_stage_box(flow_left + Inches(5.24), t3_y, box_w, box_h, "11", "Verification & Audit", "Synthetic probe verified; trigger lock audit", COLOR_EMERALD)

    tb_bot_diag = slide.shapes.add_textbox(flow_left + Inches(0.2), flow_top + Inches(4.25), flow_w - Inches(0.4), Inches(0.4))
    tfbd = tb_bot_diag.text_frame
    tfbd.margin_left = tfbd.margin_top = tfbd.margin_right = tfbd.margin_bottom = 0
    p = tfbd.paragraphs[0]
    p.text = "Complete Execution Trace: 11 Verified Stages from Raw Log to Sealed Audit Record"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p.alignment = PP_ALIGN.CENTER

    # --- RIGHT SIDE: SUMMARY BREAKDOWN CARD ---
    right_x = Inches(7.85)
    right_w = Inches(4.683)
    add_card(slide, right_x, Inches(1.85), right_w, Inches(4.8), COLOR_CARD_BG, COLOR_CYAN)

    tb_r = slide.shapes.add_textbox(right_x + Inches(0.25), Inches(2.05), right_w - Inches(0.5), Inches(4.45))
    tfr = tb_r.text_frame
    tfr.word_wrap = True
    tfr.margin_left = tfr.margin_right = tfr.margin_top = tfr.margin_bottom = 0

    p = tfr.paragraphs[0]
    p.text = "THE 11 VERIFIED STAGES"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(1)

    p = tfr.add_paragraph()
    p.text = "Deterministic Execution Trace"
    p.font.name = FONT_HEADING
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(6)

    stages = [
        "1. Event Ingestion: Raw SSH authentication records stored in raw_logs.",
        "2. Feature Pipeline: 1-min sliding window feature vector computed.",
        "3. Threat Detection: Rule and Isolation Forest alert generated.",
        "4. Incident Creation: Formal incident record persisted with status OPEN.",
        "5. AI Phase A: Agent executes 4 read-only queries (≤ 5 rounds ceiling).",
        "6. AI Phase B: Structured JSON dossier and MITRE ATT&CK v20.1 synthesis.",
        "7. Provenance Gate: AuthorizedProvenanceSet verifies cited entities.",
        "8. Response Proposal: SHA-256 digest locks action parameters.",
        "9. Independent Approval: Two-Person Integrity enforced (HTTP 403 on self-approval).",
        "10. Simulation Execution: Action committed to simulated_blocklist_entries.",
        "11. Verification & Audit: Synthetic probe test & trigger-protected audit lock."
    ]
    for s in stages:
        p = tfr.add_paragraph()
        p.text = s
        p.font.name = FONT_BODY
        p.font.size = Pt(8.5)
        p.font.color.rgb = COLOR_TEXT_BODY
        p.space_after = Pt(2.2)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 9 - End-to-End Workflow):\n"
        "Slide 9 traces an incident through our complete 11-stage workflow.\n"
        "Stages 1 through 4 ingest raw authentication events, compute sliding-window feature vectors, evaluate detection engines, and create formal incident records.\n"
        "In Stages 5 through 7, the AI agent performs read-only tool discovery, synthesizes a structured dossier, and passes the provenance validation gate.\n"
        "In Stages 8 through 11, the agent proposes containment with a locked SHA-256 digest, an independent analyst approves the action under Two-Person Integrity, the worker executes simulation-only containment, and a synthetic probe verifies interception before audit locking.\n\n"
        "TIMING: ~45 seconds (Cumulative: 6:20)."
    ))

def build_slide_10_human_in_the_loop(prs):
    """Slide 10: Human-in-the-Loop Governance & Response Simulation"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Human-in-the-Loop Governance & Response Simulation",
               "Two-Person Integrity, SHA-256 parameter locking, and simulation-only response execution",
               "Human Governance • Response Safety", 10)

    col_width = Inches(3.7)
    col_gap = Inches(0.31)
    top_pos = Inches(1.85)
    card_h = Inches(4.8)

    def populate_card(left, tag, title, bullets, tag_col):
        add_card(slide, left, top_pos, col_width, card_h, COLOR_CARD_BG, tag_col)
        tb = slide.shapes.add_textbox(left + Inches(0.28), top_pos + Inches(0.32), col_width - Inches(0.56), card_h - Inches(0.45))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = tag
        p.font.name = FONT_HEADING
        p.font.size = Pt(9.5)
        p.font.bold = True
        p.font.color.rgb = tag_col
        p.space_after = Pt(2)

        p = tf.add_paragraph()
        p.text = title
        p.font.name = FONT_HEADING
        p.font.size = Pt(14)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.space_after = Pt(8)

        for b_title, b_desc in bullets:
            pb = tf.add_paragraph()
            pb.text = "• " + b_title
            pb.font.name = FONT_HEADING
            pb.font.size = Pt(9.5)
            pb.font.bold = True
            pb.font.color.rgb = COLOR_CYAN
            pb.space_after = Pt(1)

            pbd = tf.add_paragraph()
            pbd.text = "   " + b_desc
            pbd.font.name = FONT_BODY
            pbd.font.size = Pt(9)
            pbd.font.color.rgb = COLOR_TEXT_BODY
            pbd.space_after = Pt(6)

    # Card 1: Two-Person Integrity
    populate_card(
        Inches(0.8), "01. SEPARATION OF DUTIES", "Two-Person Integrity (TPI)",
        [
            ("Proposer ≠ Approver (API Layer):", "Application-level separation: proposing analyst or agent is forbidden from self-approving containment (HTTP 403 Forbidden)."),
            ("Database Lifecycle Invariants:", "Monotonic state transitions enforced via relational constraints and transactional outbox boundaries."),
            ("Insider Threat Defense:", "Prevents compromised credentials or rogue automated scripts from executing unauthorized containment actions.")
        ],
        COLOR_EMERALD
    )

    # Card 2: SHA-256 Digest Invariance
    populate_card(
        Inches(0.8) + col_width + col_gap, "02. PARAMETER LOCKING", "SHA-256 Digest Invariance",
        [
            ("Cryptographic Hash Binding:", "Proposal locks action parameters: D_prop = SHA-256(Action || TargetIP || Parameters)."),
            ("Pre-Execution Digest Check:", "At approval submission, backend recalculates D_exec over submitted payload parameters."),
            ("Tamper Abort Invariant:", "If D_prop ≠ D_exec, execution fails immediately. Mitigates Time-of-Check to Time-of-Use (TOCTOU) attacks.")
        ],
        COLOR_CYAN
    )

    # Card 3: Simulation Ledger
    populate_card(
        Inches(0.8) + (col_width + col_gap)*2, "03. SAFE CONTAINMENT", "Simulation-Only Execution",
        [
            ("Simulation-Only Response:", "Simulation-only response execution without live firewall or host modifications."),
            ("Database Ledger Confinement:", "Approved actions are committed strictly to the PostgreSQL simulated_blocklist_entries table."),
            ("Operational Safety Invariant:", "Avoiding direct modifications to live firewall and host settings.")
        ],
        COLOR_PURPLE
    )

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 10 - Human-in-the-Loop Governance):\n"
        "Our containment governance enforces strict human oversight.\n"
        "Two-Person Integrity requires separate proposer and approver identities; self-approval attempts return HTTP 403 Forbidden.\n"
        "At proposal time, action parameters are locked with a SHA-256 digest, preventing tampering before execution.\n"
        "Crucially, containment is simulation-only: approved actions are written exclusively to the PostgreSQL simulated_blocklist_entries ledger, avoiding direct modifications to live firewall and host settings.\n"
        "This allows SOC teams to validate automated response logic and operational impact without directly modifying live firewall or host settings.\n\n"
        "TIMING: ~40 seconds (Cumulative: 7:00)."
    ))

def build_slide_11_verification_immutability(prs):
    """Slide 11: Response Lifecycle (Strict Unambiguous Linear Sequence 1 -> 2 -> 3 -> 4 -> 5 -> 6)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Post-Execution Verification & Trigger-Protected Audit Logging",
               "Automated synthetic probe verification and PostgreSQL trigger-protected audit logging",
               "Verification & Audit Protection • Figure 3", 11)

    diag_left = Inches(0.8)
    diag_top = Inches(1.85)
    diag_w = Inches(6.8)
    diag_h = Inches(4.8)
    add_card(slide, diag_left, diag_top, diag_w, diag_h, COLOR_DIAGRAM_BG, COLOR_CYAN_DARK, 1.5)

    # Title Bar inside diagram container
    tb_title = slide.shapes.add_textbox(diag_left + Inches(0.15), diag_top + Inches(0.08), diag_w - Inches(0.3), Inches(0.24))
    tft = tb_title.text_frame
    tft.margin_left = tft.margin_top = tft.margin_right = tft.margin_bottom = 0
    p = tft.paragraphs[0]
    p.text = "LINEAR RESPONSE LIFECYCLE (UNAMBIGUOUS SEQUENCE: 1 → 2 → 3 → 4 → 5 → 6)"
    p.font.name = FONT_HEADING
    p.font.size = Pt(8.2)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN

    # 6 Strict Linear Sequential Steps
    steps = [
        ("01", "Action Proposal", "PROPOSED", "Agent proposes containment; SHA-256 parameter digest locked in DB", COLOR_CYAN),
        ("02", "Two-Person Approval", "APPROVED", "Independent analyst approval (Proposer != Approver; HTTP 403 on self-approval)", COLOR_EMERALD),
        ("03", "Transactional Outbox", "DISPATCHED", "Atomic DB commit writes outbox event, dispatching to response worker queue", COLOR_CYAN),
        ("04", "Simulation Ledger", "EXECUTED", "Worker commits block rule to simulated_blocklist_entries (zero OS impact)", COLOR_PURPLE),
        ("05", "Synthetic Verification", "VERIFIED", "System injects synthetic auth probe to verify simulated ledger interception", COLOR_EMERALD),
        ("06", "Audit Event Logging", "AUDIT EVENT RECORDED", "PostgreSQL BEFORE UPDATE/DELETE trigger blocks runtime log modification", COLOR_AMBER)
    ]

    card_x = diag_left + Inches(0.2)
    card_w = Inches(6.4)
    card_h = Inches(0.48)
    step_y_base = diag_top + Inches(0.36)
    spacing = Inches(0.66)

    for i, (num, title, state, desc, col) in enumerate(steps):
        y = step_y_base + i * spacing
        add_card(slide, card_x, y, card_w, card_h, COLOR_CARD_BG, col, 1)

        # State badge on left inside card
        tb_badge = slide.shapes.add_textbox(card_x + Inches(0.12), y + Inches(0.08), Inches(1.95), card_h - Inches(0.16))
        tf_b = tb_badge.text_frame
        tf_b.word_wrap = False
        tf_b.margin_left = tf_b.margin_top = tf_b.margin_right = tf_b.margin_bottom = 0
        p = tf_b.paragraphs[0]
        p.text = f"{num}. {state}"
        p.font.name = FONT_HEADING
        p.font.size = Pt(8.0)
        p.font.bold = True
        p.font.color.rgb = col

        # Description text on right inside card
        tb_desc = slide.shapes.add_textbox(card_x + Inches(2.12), y + Inches(0.06), card_w - Inches(2.2), card_h - Inches(0.12))
        tf_d = tb_desc.text_frame
        tf_d.word_wrap = True
        tf_d.margin_left = tf_d.margin_top = tf_d.margin_right = tf_d.margin_bottom = 0
        p = tf_d.paragraphs[0]
        p.text = title + " — " + desc
        p.font.name = FONT_BODY
        p.font.size = Pt(7.5)
        p.font.color.rgb = COLOR_TEXT_BODY

        # Downward connector arrow between cards (except after the last card)
        if i < 5:
            tb_arr = slide.shapes.add_textbox(card_x + Inches(3.0), y + card_h, Inches(0.4), Inches(0.18))
            tf_a = tb_arr.text_frame
            tf_a.margin_left = tf_a.margin_top = tf_a.margin_right = tf_a.margin_bottom = 0
            p = tf_a.paragraphs[0]
            p.text = "▼"
            p.font.name = FONT_HEADING
            p.font.size = Pt(8.5)
            p.font.bold = True
            p.font.color.rgb = COLOR_CYAN
            p.alignment = PP_ALIGN.CENTER

    # Bottom status bar inside diagram
    tb_bot = slide.shapes.add_textbox(diag_left + Inches(0.2), diag_top + Inches(4.4), diag_w - Inches(0.4), Inches(0.3))
    tf_bot = tb_bot.text_frame
    tf_bot.margin_left = tf_bot.margin_right = tf_bot.margin_top = tf_bot.margin_bottom = 0
    p = tf_bot.paragraphs[0]
    p.text = "Strict Sequence Invariant: 1. Proposal ➔ 2. Approval ➔ 3. Outbox ➔ 4. Simulation ➔ 5. Verification ➔ 6. Audit"
    p.font.name = FONT_MONO
    p.font.size = Pt(7.8)
    p.font.color.rgb = COLOR_TEXT_DIM
    p.alignment = PP_ALIGN.CENTER

    # --- RIGHT SIDE: 2 STRUCTURED DETAIL CARDS ---
    right_x = Inches(7.85)
    right_w = Inches(4.683)
    card_h_r = Inches(2.3)
    gap_r = Inches(0.2)

    # Card 1: Synthetic Probe Verification
    add_card(slide, right_x, Inches(1.85), right_w, card_h_r, COLOR_CARD_BG, COLOR_EMERALD)
    tb_c1 = slide.shapes.add_textbox(right_x + Inches(0.28), Inches(2.1), right_w - Inches(0.56), card_h_r - Inches(0.35))
    tf1 = tb_c1.text_frame
    tf1.word_wrap = True
    tf1.margin_left = tf1.margin_right = tf1.margin_top = tf1.margin_bottom = 0

    p = tf1.paragraphs[0]
    p.text = "SYNTHETIC PROBE VERIFICATION"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p.space_after = Pt(1)

    p = tf1.add_paragraph()
    p.text = "Closed-Loop Containment Check"
    p.font.name = FONT_HEADING
    p.font.size = Pt(12.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(4)

    p_bullets = [
        ("Lifecycle State Machine:", "PROPOSED -> APPROVED -> EXECUTED_SIMULATED -> VERIFIED."),
        ("Automated Probe Injection:", "System injects a synthetic auth attempt matching the blocked IP/username."),
        ("Reconciliation Validation:", "Transitions to VERIFIED only when the probe is intercepted by the simulated ledger. Otherwise flags FAILED_VERIFICATION.")
    ]
    for b_head, b_desc in p_bullets:
        pb = tf1.add_paragraph()
        pb.text = "• " + b_head + " " + b_desc
        pb.font.name = FONT_BODY
        pb.font.size = Pt(8.5)
        pb.font.color.rgb = COLOR_TEXT_BODY
        pb.space_after = Pt(2)

    # Card 2: Trigger-Protected Audit Logging
    add_card(slide, right_x, Inches(1.85) + card_h_r + gap_r, right_w, card_h_r, COLOR_CARD_BG, COLOR_CYAN)
    tb_c2 = slide.shapes.add_textbox(right_x + Inches(0.28), Inches(1.85) + card_h_r + gap_r + Inches(0.25), right_w - Inches(0.56), card_h_r - Inches(0.35))
    tf2 = tb_c2.text_frame
    tf2.word_wrap = True
    tf2.margin_left = tf2.margin_right = tf2.margin_top = tf2.margin_bottom = 0

    p = tf2.paragraphs[0]
    p.text = "DATABASE-ENFORCED AUDIT PROTECTION"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(1)

    p = tf2.add_paragraph()
    p.text = "PostgreSQL Runtime UPDATE/DELETE Trigger"
    p.font.name = FONT_HEADING
    p.font.size = Pt(12.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(4)

    a_bullets = [
        ("fn_prevent_immutable_modification():", "BEFORE UPDATE OR DELETE trigger attached to audit_logs table."),
        ("SQL EXCEPTION Rejection:", "Blocks UPDATE and DELETE commands executed through application runtime connections."),
        ("Runtime Append-Only Preservation:", "Protects forensic logs against application compromise and runtime alteration without claiming absolute immutability against database administrators with privileged access.")
    ]
    for b_head, b_desc in a_bullets:
        pb = tf2.add_paragraph()
        pb.text = "• " + b_head + " " + b_desc
        pb.font.name = FONT_BODY
        pb.font.size = Pt(8.5)
        pb.font.color.rgb = COLOR_TEXT_BODY
        pb.space_after = Pt(2)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 11 - Post-Execution Verification & Trigger-Protected Audit Logging):\n"
        "Slide 11 illustrates the sequential response lifecycle: from action proposal, through two-person approval, transactional outbox dispatch, simulation ledger execution, synthetic probe verification, to final audit recording.\n"
        "To ensure closed-loop verification, the worker injects a synthetic authentication attempt matching the blocked entity, advancing to VERIFIED only when intercepted by the simulation ledger.\n"
        "For forensic integrity, a PostgreSQL BEFORE UPDATE OR DELETE trigger protects the audit_logs table, blocking SQL modification commands during application runtime without claiming absolute immunity against superusers with direct database administrative access.\n\n"
        "TIMING: ~40 seconds (Cumulative: 7:40)."
    ))

def build_slide_12_tech_stack(prs):
    """Slide 12: Implementation & Technology Stack (Accurate, Verified Technologies)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Implementation & Technology Stack",
               "Implemented technologies, deployment architecture, and database design",
               "Implementation • System Stack", 12)

    card_w = Inches(5.7)
    card_h = Inches(2.3)
    gap_x = Inches(0.333)
    gap_y = Inches(0.2)
    base_y = Inches(1.85)

    layers = [
        ("BACKEND ENGINE & API CORE", "Python 3.13 • FastAPI • Pydantic v2", [
            ("Asynchronous Backend:", "FastAPI backend orchestrating ingestion, sliding-window aggregation, and incident triage."),
            ("Strict Schema Validation:", "Pydantic v2 models enforce input validation and response contracts across all endpoints."),
            ("ORM & Schema Migrations:", "SQLAlchemy 2.0.35 ORM integrated with Alembic version-controlled migrations.")
        ], COLOR_CYAN),

        ("DATABASE & STORAGE LAYER", "PostgreSQL 18.6 • Least-Privilege Role", [
            ("16 Domain Tables + 1 Alembic:", "Relational schema linking telemetry, anomaly scores, incidents, and audit trails."),
            ("Zero DELETE App Role:", "Dedicated sentinel_app_role granted Zero DELETE privileges on application tables."),
            ("Trigger-Protected Audit Logs:", "PostgreSQL triggers block UPDATE and DELETE commands on audit_logs during runtime.")
        ], COLOR_EMERALD),

        ("ARTIFICIAL INTELLIGENCE CORE", "Google Gemini 3.5 Flash-Lite", [
            ("Constrained Orchestration:", "Integrated via Google GenAI REST API with strict prompt contracts."),
            ("Decoupled Investigation:", "Phase A tool discovery (≤5 turns) + Phase B structured dossier synthesis."),
            ("Taxonomy Validation:", "Server-authoritative MITRE ATT&CK v20.1 catalog validation.")
        ], COLOR_PURPLE),

        ("DEPLOYMENT & DASHBOARD", "Docker Compose v2 • React 19 • Tailwind CSS", [
            ("Network Topology:", "Six Docker services across five networks: three internal, one ingress and one egress."),
            ("Real-Time SOC Dashboard:", "React 19 + TypeScript + Vite interface with live incident feeds and two-person queues."),
            ("Containerized Deployment:", "Standardized multi-container orchestration managed via Docker Compose.")
        ], COLOR_AMBER)
    ]

    for idx, (head, subhead, bullets, col) in enumerate(layers):
        r = idx // 2
        c = idx % 2
        x = Inches(0.8) + c * (card_w + gap_x)
        y = base_y + r * (card_h + gap_y)

        add_card(slide, x, y, card_w, card_h, COLOR_CARD_BG, col, 1)
        tb = slide.shapes.add_textbox(x + Inches(0.18), y + Inches(0.12), card_w - Inches(0.36), card_h - Inches(0.24))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = head
        p.font.name = FONT_HEADING
        p.font.size = Pt(9)
        p.font.bold = True
        p.font.color.rgb = col
        p.space_after = Pt(1)

        p = tf.add_paragraph()
        p.text = subhead
        p.font.name = FONT_HEADING
        p.font.size = Pt(12)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.space_after = Pt(4)

        for b_title, b_desc in bullets:
            pb = tf.add_paragraph()
            pb.text = "• " + b_title + " " + b_desc
            pb.font.name = FONT_BODY
            pb.font.size = Pt(8.5)
            pb.font.color.rgb = COLOR_TEXT_BODY
            pb.space_after = Pt(2)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 12 - Technology Stack):\n"
        "Our implementation is built on modern open-source foundations.\n"
        "The backend uses Python 3.13, FastAPI, Pydantic v2, and SQLAlchemy with Alembic migrations.\n"
        "PostgreSQL 18.6 manages 16 domain tables under a dedicated role with zero DELETE privileges on application tables.\n"
        "Google Gemini 3.5 Flash-Lite powers the AI investigation via REST API.\n"
        "The deployment is orchestrated with Docker Compose across six Docker services and five networks: three internal, one ingress, and one egress, fronted by a React 19 and Tailwind CSS dashboard.\n\n"
        "TIMING: ~30 seconds (Cumulative: 8:10)."
    ))

def build_slide_13_results(prs):
    """Slide 13: Empirical Evaluation & Validation Results (Supported Scope)"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Empirical Evaluation & Verification Results",
               "Automated testing of implementation behaviour, security invariants, and deployment configuration",
               "Evaluation • Experimental Results", 13)

    metric_w = Inches(2.7)
    metric_gap = Inches(0.31)
    metric_h = Inches(1.2)
    top_y = Inches(1.85)

    metrics = [
        ("197 / 197", "REGRESSION TESTS", "100% Passed in 6.06s", COLOR_EMERALD),
        ("126 / 126", "AGENT & MEMORY TESTS", "100% Passed in 8.21s", COLOR_CYAN),
        ("15 CASES", "PROMPT INJECTION SUITE", "Evaluated against mock LLM", COLOR_PURPLE),
        ("0 FINDINGS", "STATIC SECRET AUDIT", "211 Tracked Files Verified", COLOR_EMERALD)
    ]

    for idx, (val, title, sub, col) in enumerate(metrics):
        x = Inches(0.8) + idx * (metric_w + metric_gap)
        add_card(slide, x, top_y, metric_w, metric_h, COLOR_CARD_BG, col, 1.5)
        tb = slide.shapes.add_textbox(x + Inches(0.1), top_y + Inches(0.08), metric_w - Inches(0.2), metric_h - Inches(0.16))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = val
        p.font.name = FONT_HEADING
        p.font.size = Pt(20)
        p.font.bold = True
        p.font.color.rgb = col
        p.alignment = PP_ALIGN.CENTER
        p.space_after = Pt(1)

        p = tf.add_paragraph()
        p.text = title
        p.font.name = FONT_HEADING
        p.font.size = Pt(9)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.alignment = PP_ALIGN.CENTER

        p = tf.add_paragraph()
        p.text = sub
        p.font.name = FONT_BODY
        p.font.size = Pt(8.5)
        p.font.color.rgb = COLOR_TEXT_MUTED
        p.alignment = PP_ALIGN.CENTER

    bottom_y = Inches(3.25)
    bot_card_h = Inches(3.4)
    
    # Left: Security Invariants
    add_card(slide, Inches(0.8), bottom_y, Inches(5.7), bot_card_h, COLOR_CARD_BG, COLOR_CYAN)
    tb_l = slide.shapes.add_textbox(Inches(1.08), bottom_y + Inches(0.32), Inches(5.14), bot_card_h - Inches(0.45))
    tfl = tb_l.text_frame
    tfl.word_wrap = True
    tfl.margin_left = tfl.margin_right = tfl.margin_top = tfl.margin_bottom = 0

    p = tfl.paragraphs[0]
    p.text = "SECURITY INVARIANT VALIDATION"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_CYAN
    p.space_after = Pt(2)

    p = tfl.add_paragraph()
    p.text = "Automated Adversarial & Boundary Testing"
    p.font.name = FONT_HEADING
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(6)

    sec_bullets = [
        ("Two-Person Integrity Enforcement:", "Self-approval attempts in the tested cases were rejected with HTTP 403."),
        ("SHA-256 Digest Tamper Detection:", "Parameter tampering between proposal and approval detected and rejected immediately."),
        ("Prompt Injection Test Suite:", "15 prompt-injection test cases evaluated against mock LLM responses (instruction overrides, payload smuggling in usernames)."),
        ("Frontend Invariant Verification:", "4 core React security UI invariants verified under automated testing.")
    ]
    for b_title, b_desc in sec_bullets:
        pb = tfl.add_paragraph()
        pb.text = "• " + b_title
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfl.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.5)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(4)

    # Right: Infrastructure Rehearsal
    add_card(slide, Inches(6.833), bottom_y, Inches(5.7), bot_card_h, COLOR_CARD_BG, COLOR_EMERALD)
    tb_r = slide.shapes.add_textbox(Inches(7.113), bottom_y + Inches(0.32), Inches(5.14), bot_card_h - Inches(0.45))
    tfr = tb_r.text_frame
    tfr.word_wrap = True
    tfr.margin_left = tfr.margin_right = tfr.margin_top = tfr.margin_bottom = 0

    p = tfr.paragraphs[0]
    p.text = "DEPLOYMENT & TEST INVENTORY"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p.space_after = Pt(2)

    p = tfr.add_paragraph()
    p.text = "Automated Verification Coverage"
    p.font.name = FONT_HEADING
    p.font.size = Pt(13)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(6)

    dep_bullets = [
        ("Backend Test Inventory:", "Project repository maintains a collected inventory of 1,331 automated test cases across submodules."),
        ("Docker Deployment Rehearsal:", "Multi-container deployment verified on local Docker Engine 29.9.2 across six Docker services and 5 bridge networks."),
        ("Static Secret Hygiene:", "Automated security scan across all 211 repository files confirmed zero exposed credentials or API keys."),
        ("Architectural Invariant Coverage:", "Automated tests confirm deterministic rule execution, state machine transitions, and simulation ledger integrity.")
    ]
    for b_title, b_desc in dep_bullets:
        pb = tfr.add_paragraph()
        pb.text = "• " + b_title
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tfr.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(8.5)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(4)

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 13 - Evaluation & Results):\n"
        "The latest validation included 197 Phase 12 deployment regression tests and 126 agent and memory tests. Separately, the repository maintains a collected inventory of 1,331 automated backend test cases across its submodules.\n"
        "In security boundary testing, self-approval attempts in the tested cases were rejected with HTTP 403, and 15 prompt injection test cases were evaluated against mock LLM responses.\n"
        "Furthermore, local multi-container deployment was rehearsed on Docker Engine 29.9.2, and static secret scanning across 211 tracked files confirmed zero exposed credentials.\n\n"
        "TIMING: ~45 seconds (Cumulative: 8:55)."
    ))

def build_slide_14_conclusion(prs):
    """Slide 14: Limitations, Future Work & Conclusion"""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    set_slide_background(slide)
    add_header(slide, "Limitations, Future Research & Conclusion",
               "Academic scope appraisal, future research directions, and concluding summary",
               "Track 02: Conclusion & Q&A • Slide 14", 14)

    col_width = Inches(3.7)
    col_gap = Inches(0.31)
    top_pos = Inches(1.85)
    card_h = Inches(4.8)

    def populate_card(left, tag, title, bullets, tag_col):
        add_card(slide, left, top_pos, col_width, card_h, COLOR_CARD_BG, tag_col)
        tb = slide.shapes.add_textbox(left + Inches(0.28), top_pos + Inches(0.32), col_width - Inches(0.56), card_h - Inches(0.45))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p = tf.paragraphs[0]
        p.text = tag
        p.font.name = FONT_HEADING
        p.font.size = Pt(9.5)
        p.font.bold = True
        p.font.color.rgb = tag_col
        p.space_after = Pt(2)

        p = tf.add_paragraph()
        p.text = title
        p.font.name = FONT_HEADING
        p.font.size = Pt(14)
        p.font.bold = True
        p.font.color.rgb = COLOR_TEXT_WHITE
        p.space_after = Pt(8)

        for b_title, b_desc in bullets:
            pb = tf.add_paragraph()
            pb.text = "• " + b_title
            pb.font.name = FONT_HEADING
            pb.font.size = Pt(9.5)
            pb.font.bold = True
            pb.font.color.rgb = COLOR_CYAN
            pb.space_after = Pt(1)

            pbd = tf.add_paragraph()
            pbd.text = "   " + b_desc
            pbd.font.name = FONT_BODY
            pbd.font.size = Pt(9)
            pbd.font.color.rgb = COLOR_TEXT_BODY
            pbd.space_after = Pt(6)

    # Card 1: Academic Limitations
    populate_card(
        Inches(0.8), "ACADEMIC LIMITATIONS", "Honest Scope Boundaries",
        [
            ("Synthetic Telemetry Ingestion:", "Evaluated on synthetically generated SSH authentication events using RFC 5737 TEST-NET ranges; live deployment requires multi-protocol syslog adapters."),
            ("Simulation-Only Confinement:", "Response execution is confined strictly to the PostgreSQL simulation ledger, without direct hardware SDN or cloud firewall driver integrations."),
            ("Password Telemetry Absence:", "Distinguishing spray vs targeted dictionary attacks without plaintext passwords relies solely on distinct username cardinality.")
        ],
        COLOR_AMBER
    )

    # Card 2: Future Research Roadmap
    populate_card(
        Inches(0.8) + col_width + col_gap, "FUTURE ROADMAP", "Expanding Research Horizons",
        [
            ("Standard Benchmark Evaluation:", "Benchmarking detection models against public datasets (such as CIC-IDS2017 and UNSW-NB15)."),
            ("Hardware & Cloud Connectors:", "Developing optional, human-gated drivers for OpenFlow SDN controllers and cloud security groups."),
            ("Adversarial Red/Blue Teaming:", "Introducing adversarial testing to evaluate prompt injection boundaries and detection evasion.")
        ],
        COLOR_CYAN
    )

    # Card 3: Core Contributions & Q&A
    add_card(slide, Inches(0.8) + (col_width + col_gap)*2, top_pos, col_width, card_h, COLOR_CARD_BG, COLOR_EMERALD)
    tb3 = slide.shapes.add_textbox(Inches(0.8) + (col_width + col_gap)*2 + Inches(0.28), top_pos + Inches(0.32), col_width - Inches(0.56), card_h - Inches(0.45))
    tf3 = tb3.text_frame
    tf3.word_wrap = True
    tf3.margin_left = tf3.margin_right = tf3.margin_top = tf3.margin_bottom = 0

    p = tf3.paragraphs[0]
    p.text = "CORE CONTRIBUTIONS & Q&A"
    p.font.name = FONT_HEADING
    p.font.size = Pt(9.5)
    p.font.bold = True
    p.font.color.rgb = COLOR_EMERALD
    p.space_after = Pt(2)

    p = tf3.add_paragraph()
    p.text = "Thank You!"
    p.font.name = FONT_HEADING
    p.font.size = Pt(16)
    p.font.bold = True
    p.font.color.rgb = COLOR_TEXT_WHITE
    p.space_after = Pt(6)

    bullets3 = [
        ("Safety-Focused Architecture:", "Demonstrated that generative AI can assist cybersecurity incident investigation without unconstrained operational risks."),
        ("Strict Trust Boundaries:", "Read-only tools, AuthorizedProvenanceSet citation validation, Two-Person Integrity, and simulation ledgers establish a defensible investigation workflow.")
    ]
    for b_title, b_desc in bullets3:
        pb = tf3.add_paragraph()
        pb.text = "• " + b_title
        pb.font.name = FONT_HEADING
        pb.font.size = Pt(9.5)
        pb.font.bold = True
        pb.font.color.rgb = COLOR_CYAN
        pb.space_after = Pt(1)

        pbd = tf3.add_paragraph()
        pbd.text = "   " + b_desc
        pbd.font.name = FONT_BODY
        pbd.font.size = Pt(9)
        pbd.font.color.rgb = COLOR_TEXT_BODY
        pbd.space_after = Pt(6)

    p_close = tf3.add_paragraph()
    p_close.text = "PAPER ID: CSET201  |  TRACK 02\nPranav Mahesh Palled & Omkar Gurav\nKLS Gogte Institute of Technology\n\nOpen for Questions & Discussion."
    p_close.font.name = FONT_MONO
    p_close.font.size = Pt(8.8)
    p_close.font.bold = True
    p_close.font.color.rgb = COLOR_EMERALD

    add_speaker_notes(slide, (
        "PRESENTER SCRIPT (Slide 14 - Limitations, Future Work & Conclusion):\n"
        "To conclude, we acknowledge our academic scope: telemetry was synthetically generated using RFC 5737 TEST-NET ranges, response containment is confined to a simulation database ledger, and analysis relies on username cardinality without plaintext passwords.\n"
        "Our future roadmap includes benchmarking against public datasets like CIC-IDS2017 and developing human-gated drivers for hardware SDN controllers.\n"
        "In conclusion, SentinelAgent demonstrates that AI can assist incident investigation safely through read-only tools, citation provenance, Two-Person Integrity, and simulation confinement.\n"
        "Thank you, and we welcome your questions.\n\n"
        "TIMING: ~35 seconds (Cumulative: 9:30)."
    ))

# ==========================================
# MAIN EXECUTION
# ==========================================
def main():
    prs = Presentation()
    prs.slide_width = SLIDE_WIDTH
    prs.slide_height = SLIDE_HEIGHT

    print(f"Building presentation: {OUTPUT_PPTX}")
    print(f"Slide Dimensions: {prs.slide_width.inches} x {prs.slide_height.inches} inches (16:9 widescreen)")

    build_slide_01_title(prs)
    build_slide_02_problem(prs)
    build_slide_03_gap_objectives(prs)
    build_slide_04_architecture(prs)
    build_slide_05_feature_pipeline(prs)
    build_slide_06_detection_engine(prs)
    build_slide_07_ai_investigation(prs)
    build_slide_08_provenance_barrier(prs)
    build_slide_09_workflow(prs)
    build_slide_10_human_in_the_loop(prs)
    build_slide_11_verification_immutability(prs)
    build_slide_12_tech_stack(prs)
    build_slide_13_results(prs)
    build_slide_14_conclusion(prs)

    prs.save(OUTPUT_PPTX)
    print(f"Successfully generated {TOTAL_SLIDES}-slide presentation: {OUTPUT_PPTX}")

if __name__ == "__main__":
    main()

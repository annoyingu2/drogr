"""Generate DRØGR app launcher icons at all required sizes."""
from PIL import Image, ImageDraw, ImageFont
import os

# DRØGR Polar Night palette
BG_COLOR = (11, 14, 20)          # #0B0E14  Deep Obsidian
SURFACE_COLOR = (26, 35, 50)     # #1A2332  Deep Arctic Blue
ACCENT_COLOR = (0, 245, 255)     # #00F5FF  Cyan accent
TEXT_COLOR = (216, 222, 233)      # #D8DEE9  Snow Storm

def create_icon(size):
    """Create a DRØGR icon at the given size."""
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Outer circle — surface color (slightly lighter bg)
    margin = max(1, size // 32)
    draw.ellipse([margin, margin, size - margin - 1, size - margin - 1],
                 fill=SURFACE_COLOR)
    
    # Inner subtle ring — accent glow
    ring_width = max(1, size // 24)
    draw.ellipse([margin, margin, size - margin - 1, size - margin - 1],
                 outline=ACCENT_COLOR, width=ring_width)
    
    # Draw the Ø character centered
    # Try to use a good system font, fallback to default
    font_size = int(size * 0.55)
    font = None
    
    # Try various fonts that have good Ø rendering
    font_paths = [
        "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/consola.ttf",
        "C:/Windows/Fonts/calibri.ttf",
    ]
    
    for fp in font_paths:
        if os.path.exists(fp):
            try:
                font = ImageFont.truetype(fp, font_size)
                break
            except Exception:
                continue
    
    if font is None:
        font = ImageFont.load_default()
    
    char = "Ø"
    
    # Get text bounding box for centering
    bbox = draw.textbbox((0, 0), char, font=font)
    text_width = bbox[2] - bbox[0]
    text_height = bbox[3] - bbox[1]
    
    x = (size - text_width) / 2 - bbox[0]
    y = (size - text_height) / 2 - bbox[1]
    
    # Draw Ø in accent cyan
    draw.text((x, y), char, fill=ACCENT_COLOR, font=font)
    
    return img

def create_maskable_icon(size):
    """Create a maskable icon with safe zone padding."""
    img = Image.new('RGBA', (size, size), BG_COLOR + (255,))
    draw = ImageDraw.Draw(img)
    
    # For maskable icons, the safe zone is the inner 80%
    # Draw the icon content in the center
    inner_size = int(size * 0.7)
    offset = (size - inner_size) // 2
    
    # Circle background
    draw.ellipse([offset, offset, offset + inner_size - 1, offset + inner_size - 1],
                 fill=SURFACE_COLOR)
    
    ring_width = max(1, inner_size // 24)
    draw.ellipse([offset, offset, offset + inner_size - 1, offset + inner_size - 1],
                 outline=ACCENT_COLOR, width=ring_width)
    
    # Ø character
    font_size = int(inner_size * 0.55)
    font = None
    font_paths = [
        "C:/Windows/Fonts/segoeui.ttf",
        "C:/Windows/Fonts/arial.ttf",
        "C:/Windows/Fonts/consola.ttf",
    ]
    for fp in font_paths:
        if os.path.exists(fp):
            try:
                font = ImageFont.truetype(fp, font_size)
                break
            except Exception:
                continue
    if font is None:
        font = ImageFont.load_default()
    
    char = "Ø"
    bbox = draw.textbbox((0, 0), char, font=font)
    text_width = bbox[2] - bbox[0]
    text_height = bbox[3] - bbox[1]
    x = (size - text_width) / 2 - bbox[0]
    y = (size - text_height) / 2 - bbox[1]
    draw.text((x, y), char, fill=ACCENT_COLOR, font=font)
    
    return img


# Android mipmap sizes
android_sizes = {
    'mipmap-mdpi': 48,
    'mipmap-hdpi': 72,
    'mipmap-xhdpi': 96,
    'mipmap-xxhdpi': 144,
    'mipmap-xxxhdpi': 192,
}

base_res = r'D:\commapp\drogr\android\app\src\main\res'

for folder, size in android_sizes.items():
    path = os.path.join(base_res, folder, 'ic_launcher.png')
    icon = create_icon(size)
    icon.save(path, 'PNG')
    print(f'  ✓ {folder}/ic_launcher.png ({size}x{size})')

# Web icons
web_dir = r'D:\commapp\drogr\web\icons'
for name, size in [('Icon-192.png', 192), ('Icon-512.png', 512)]:
    icon = create_icon(size)
    icon.save(os.path.join(web_dir, name), 'PNG')
    print(f'  ✓ web/icons/{name} ({size}x{size})')

for name, size in [('Icon-maskable-192.png', 192), ('Icon-maskable-512.png', 512)]:
    icon = create_maskable_icon(size)
    icon.save(os.path.join(web_dir, name), 'PNG')
    print(f'  ✓ web/icons/{name} ({size}x{size}, maskable)')

print('\nAll icons generated.')

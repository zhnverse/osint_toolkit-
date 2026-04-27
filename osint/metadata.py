import os
import json
from pathlib import Path

SENSITIVE_EXIF_TAGS = {
    'GPSInfo', 'Make', 'Model', 'Software', 'DateTime',
    'DateTimeOriginal', 'DateTimeDigitized', 'Artist',
    'Copyright', 'ImageDescription', 'UserComment'
}

def extract_image_metadata(filepath):
    """Extract EXIF metadata from images using Pillow."""
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS
        
        img = Image.open(filepath)
        exif_raw = img._getexif()
        if not exif_raw:
            return {"info": "No EXIF data found."}
        
        exif = {}
        for tag_id, value in exif_raw.items():
            tag = TAGS.get(tag_id, str(tag_id))
            if tag == 'GPSInfo':
                gps = {}
                for gps_id, gps_val in value.items():
                    gps[GPSTAGS.get(gps_id, gps_id)] = str(gps_val)
                exif['GPSInfo'] = gps
            else:
                exif[tag] = str(value)
        
        # Flag sensitive fields
        flagged = {k: v for k, v in exif.items() if k in SENSITIVE_EXIF_TAGS}
        return {"exif": exif, "sensitive_fields": flagged}
    except ImportError:
        return {"error": "Pillow not installed. Run: pip install Pillow"}
    except Exception as e:
        return {"error": str(e)}


def extract_pdf_metadata(filepath):
    """Extract metadata from PDF files."""
    try:
        from pypdf import PdfReader
        reader = PdfReader(filepath)
        meta = reader.metadata
        if not meta:
            return {"info": "No metadata found."}
        
        result = {k.lstrip('/'): str(v) for k, v in meta.items()}
        sensitive = {k: v for k, v in result.items()
                     if any(s in k.lower() for s in ['author', 'creator', 'producer', 'date'])}
        return {"metadata": result, "sensitive_fields": sensitive}
    except ImportError:
        return {"error": "pypdf not installed. Run: pip install pypdf"}
    except Exception as e:
        return {"error": str(e)}


def extract_docx_metadata(filepath):
    """Extract metadata from DOCX files."""
    try:
        from docx import Document
        doc = Document(filepath)
        props = doc.core_properties
        result = {
            "author": props.author,
            "last_modified_by": props.last_modified_by,
            "created": str(props.created),
            "modified": str(props.modified),
            "title": props.title,
            "subject": props.subject,
            "description": props.description,
            "category": props.category,
            "keywords": props.keywords,
            "revision": props.revision,
        }
        sensitive = {k: v for k, v in result.items() if v and v not in ['None', '']}
        return {"metadata": result, "sensitive_fields": sensitive}
    except ImportError:
        return {"error": "python-docx not installed. Run: pip install python-docx"}
    except Exception as e:
        return {"error": str(e)}


def extract(filepath):
    """Auto-detect file type and extract metadata."""
    filepath = Path(filepath)
    if not filepath.exists():
        return {"error": f"File not found: {filepath}"}
    
    ext = filepath.suffix.lower()
    
    if ext in ['.jpg', '.jpeg', '.png', '.tiff', '.tif', '.bmp', '.gif', '.webp']:
        result = extract_image_metadata(filepath)
        result['file_type'] = 'image'
    elif ext == '.pdf':
        result = extract_pdf_metadata(filepath)
        result['file_type'] = 'pdf'
    elif ext in ['.docx']:
        result = extract_docx_metadata(filepath)
        result['file_type'] = 'docx'
    else:
        result = {"error": f"Unsupported file type: {ext}"}
    
    result['filename'] = filepath.name
    result['size_bytes'] = filepath.stat().st_size
    return result

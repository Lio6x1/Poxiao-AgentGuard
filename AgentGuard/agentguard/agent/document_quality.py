"""Independent byte readback and bounded previews, without invented visual approval."""
import csv
import io
import json

from .document_limits import inspect_package
from .office_render import OUTPUT_BYTES,MIMES

PREVIEW_BYTES=4*1024**2
PREVIEW_TOTAL=16*1024**2


def inspect_output(format,content,*,font_path=None):
    if format not in MIMES or type(content) is not bytes or not 0<len(content)<=OUTPUT_BYTES:
        raise ValueError('Bounded generated original required.')
    checks=[];previews=[];warnings=[]
    def check(name,details):checks.append({'name':name,'passed':True,'details':details})
    if format=='docx':
        inspect_package(content,'docx')
        from docx import Document
        document=Document(io.BytesIO(content))
        check('structure',{'paragraphs':len(document.paragraphs),'tables':len(document.tables)})
        warnings.append('docx_layout_renderer_unavailable')
    elif format=='xlsx':
        inspect_package(content,'xlsx')
        from openpyxl import load_workbook
        workbook=load_workbook(io.BytesIO(content),read_only=True,data_only=False,keep_links=False)
        try:
            if len(workbook.worksheets)>20:raise ValueError('Generated workbook exceeds sheet limit.')
            cells=0
            for sheet in workbook:
                if sheet.max_row>10001 or sheet.max_column>100:raise ValueError('Generated workbook dimensions exceed limits.')
                for row in sheet:
                    for cell in row:
                        if cell.value is not None:cells+=1
                        if cell.data_type=='f':raise ValueError('Generated workbook must contain literal values.')
                        if cells>100000:raise ValueError('Generated workbook exceeds cell limit.')
            check('structure',{'sheets':len(workbook.worksheets),'nonempty_cells':cells})
        finally:workbook.close()
        warnings.append('xlsx_layout_renderer_unavailable')
    elif format=='pdf':
        from pypdf import PdfReader
        reader=PdfReader(io.BytesIO(content),strict=True)
        if reader.is_encrypted or not 1<=len(reader.pages)<=100:raise ValueError('PDF page bound exceeded or encrypted.')
        if '/JavaScript' in reader.trailer['/Root'] or '/OpenAction' in reader.trailer['/Root']:
            raise ValueError('Generated PDF contains active content.')
        check('structure',{'pages':len(reader.pages)})
        try:import pypdfium2
        except (ImportError,OSError):warnings.append('pdf_renderer_unavailable')
        else:
            total=0
            with pypdfium2.PdfDocument(content) as document:
                if len(document)!=len(reader.pages):raise ValueError('PDF readers disagree on page count.')
                for i in range(len(document)):
                    page=document[i]
                    try:
                        width,height=page.get_size()
                        if not 0<width<=14400 or not 0<height<=14400:raise ValueError('PDF page dimensions exceed limits.')
                        bitmap=page.render(scale=min(1.5,1599/max(width,height)))
                        try:
                            output=io.BytesIO();bitmap.to_pil().save(output,format='PNG');raw=output.getvalue()
                        finally:bitmap.close()
                    finally:page.close()
                    total+=len(raw)
                    if len(raw)>PREVIEW_BYTES or total>PREVIEW_TOTAL:raise ValueError('PDF preview bound exceeded.')
                    previews.append({'content':raw,'mime':'image/png','page':i+1})
            check('render',{'backend':'pdfium','pages':len(previews),'max_dimension':1600})
            warnings.append('human_visual_review_required')
    elif format=='png':
        from PIL import Image
        image=Image.open(io.BytesIO(content))
        if image.format!='PNG' or image.width>5000 or image.height>10000:raise ValueError('PNG dimension limit exceeded.')
        image.load();check('structure',{'width':image.width,'height':image.height})
        image.thumbnail((1600,1600));output=io.BytesIO();image.save(output,format='PNG');raw=output.getvalue()
        if len(raw)>PREVIEW_BYTES:raise ValueError('PNG preview limit exceeded.')
        previews.append({'content':raw,'mime':'image/png','page':1});check('render',{'backend':'pillow','pages':1})
        warnings.append('human_visual_review_required')
    elif format=='json':
        data=json.loads(content);check('structure',{'json_type':type(data).__name__})
    elif format=='csv':
        rows=list(csv.reader(io.StringIO(content.decode('utf-8-sig'))))
        if len(rows)>10001 or any(len(row)>100 for row in rows):raise ValueError('CSV dimensions exceed limits.')
        check('structure',{'rows':len(rows)})
    else:content.decode('utf-8');check('structure',{'encoding':'utf-8'})
    return {'checks':checks,'previews':previews,'warnings':warnings,'visual_verified':False}

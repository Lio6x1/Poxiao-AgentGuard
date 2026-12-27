"""Bounded, declarative office rendering. No templates, expressions or remote assets.

The caller owns source authorization and resolves calculation snapshots. This module
only accepts their typed data; receipt text is never an authority or executable input.
"""
import csv
from datetime import datetime,date,time
from decimal import Decimal
import hashlib
import io
import json
from pathlib import Path
import re
import uuid
from xml.sax.saxutils import escape

from .table_operations import validate_table, number

SPEC_BYTES=1024**2
OUTPUT_BYTES=10*1024**2
MIMES={'docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'pdf':'application/pdf','xlsx':'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'png':'image/png','md':'text/markdown; charset=utf-8','txt':'text/plain; charset=utf-8',
    'csv':'text/csv; charset=utf-8','json':'application/json'}


def _fields(value,keys):
    if type(value) is not dict or set(value)!=set(keys):raise ValueError('Fixed report fields required.')


def _text(value,limit,*,empty=True):
    if (type(value) is not str or len(value.encode('utf-8'))>limit or (not empty and not value)
            or any(ord(c)<32 and c not in '\t\r\n' for c in value)
            or any(0xD800<=ord(c)<=0xDFFF for c in value)):
        raise ValueError('Bounded plain report text required.')
    return value


def _display(value):
    if value is None:return ''
    if type(value) is dict:return 'UNKNOWN'
    if type(value) is bool:return 'TRUE' if value else 'FALSE'
    return str(value)


def escape_cell(value):
    """Keep spreadsheet strings literal, including whitespace-prefixed formulas."""
    return "'"+value if value.lstrip().startswith(('=','+','-','@')) else value


def _temporal(value):
    """Preserve actual Excel date/time data without inventing a missing date."""
    try:
        if len(value)==10:return date.fromisoformat(value)
        try:return datetime.fromisoformat(value)
        except ValueError:return time.fromisoformat(value)
    except ValueError as error:raise ValueError('ISO date/time required.') from error


def validate_spec(spec):
    _fields(spec,('title','sections','tables','charts','source_refs'))
    try:raw=json.dumps(spec,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf-8')
    except (ValueError,TypeError,RecursionError,UnicodeError) as error:raise ValueError('JSON report required.') from error
    if len(raw)>SPEC_BYTES:raise ValueError('Report spec exceeds 1MiB.')
    _text(spec['title'],512,empty=False)
    for field,limit in (('sections',40),('tables',20),('charts',10),('source_refs',200)):
        if type(spec[field]) is not list or len(spec[field])>limit:raise ValueError('Report collection exceeds limit.')
    for section in spec['sections']:
        _fields(section,('heading','text'));_text(section['heading'],512);_text(section['text'],32768)
    cells=0;tables={}
    for table in spec['tables']:
        _fields(table,('id','title','schema','rows','source_cells','calculation_receipt'))
        _text(table['id'],64,empty=False);_text(table['title'],512,empty=False)
        if table['id'] in tables:raise ValueError('Unique table IDs required.')
        validate_table(table)
        if len(table['rows'])>10000 or type(table['calculation_receipt']) is not dict:
            raise ValueError('Bounded calculation snapshot required.')
        cells+=(len(table['rows'])+1)*len(table['schema'])
        if cells>100000:raise ValueError('Report cell limit exceeded.')
        for column in table['schema']:_text(column['name'],400,empty=False)
        for row in table['rows']:
            for column,value in zip(table['schema'],row):
                if type(value) is str:_text(value,32768)
                if column['type']=='datetime' and value is not None and type(value) is not dict:
                    _temporal(value)
        tables[table['id']]=table
    for ref in spec['source_refs']:_text(ref,512,empty=False)
    for chart in spec['charts']:
        _fields(chart,('type','title','table_id','x','y'));_text(chart['title'],512)
        if (type(chart['type']) is not str or chart['type'] not in ('bar','line','pie')
                or type(chart['table_id']) is not str or chart['table_id'] not in tables):
            raise ValueError('Fixed chart and existing table required.')
        table=tables[chart['table_id']];names=[c['name'] for c in table['schema']]
        if chart['x'] not in names or chart['y'] not in names or table['schema'][names.index(chart['y'])]['type']!='number':
            raise ValueError('Chart columns must refer to typed table values.')
        if not 1<=len(table['rows'])<=1000:raise ValueError('Chart needs 1 to 1000 data rows.')
        for row in table['rows']:
            x=row[names.index(chart['x'])];y=row[names.index(chart['y'])]
            if type(x) is dict or y is None or type(y) is dict:raise ValueError('Chart contains unknown or absent data.')
            value=number(y)
            if abs(value)>Decimal('1e100'):raise ValueError('Chart magnitude exceeds fixed renderer limits.')
            if chart['type']=='pie' and value<0:raise ValueError('Pie chart values must be nonnegative.')
        if chart['type']=='pie' and not any(number(r[names.index(chart['y'])])>0 for r in table['rows']):
            raise ValueError('Pie chart requires a positive total.')
    if len(''.join(_all_text(spec)).encode('utf-8'))>512*1024:raise ValueError('Report text exceeds limit.')
    return spec


def _all_text(spec):
    yield spec['title']
    for section in spec['sections']:yield section['heading'];yield section['text']
    for table in spec['tables']:
        yield table['title']
        for column in table['schema']:yield column['name']
        for row in table['rows']:
            for value in row:yield _display(value)
    for chart in spec['charts']:yield chart['title']
    yield from spec['source_refs']


def _font(spec,font_path):
    chars=''.join(_all_text(spec))
    if font_path is None:
        if any(ord(c)>127 for c in chars):raise ValueError('Fixed CJK font is required; configure AGENTGUARD_OFFICE_FONT.')
        return None
    path=Path(font_path)
    if (not path.is_file() or path.is_symlink() or path.stat().st_nlink!=1
            or not 0<path.stat().st_size<=32*1024**2):raise ValueError('Fixed readable font file required.')
    from fontTools.ttLib import TTFont
    from fontTools import subset
    with path.open('rb') as stream:raw=stream.read(32*1024**2+1)
    if len(raw)>32*1024**2:raise ValueError('Fixed font exceeds limit.')
    font=TTFont(io.BytesIO(raw),recalcTimestamp=False)
    try:
        required={ord(c) for c in chars if not c.isspace()}|set(range(32,127))
        if required-set(font.getBestCmap()):raise ValueError('Fixed font has missing report glyphs.')
        if font['OS/2'].fsType & 0x302:raise ValueError('Font license does not permit subset embedding.')
        if 'fvar' in font:
            from fontTools.varLib.instancer import instantiateVariableFont
            font=instantiateVariableFont(font,{axis.axisTag:axis.defaultValue for axis in font['fvar'].axes},inplace=True)
        options=subset.Options();options.recalc_timestamp=False;options.name_IDs=['*'];options.name_legacy=True
        processor=subset.Subsetter(options=options);processor.populate(unicodes=required);processor.subset(font)
        for record in font['name'].names:
            if record.nameID in (1,4,6):
                record.string='AgentGuardReport'.encode(record.getEncoding())
        target=io.BytesIO();font.save(target);return target.getvalue()
    finally:font.close()


def _markdown(spec,*,plain=False):
    def literal(value):
        if plain:return value
        return re.sub(r'([\\`*_{}\[\]()#!|])',r'\\\1',escape(value))
    lines=[literal(spec['title']) if plain else '# '+literal(spec['title']),'']
    for section in spec['sections']:
        if section['heading']:lines.extend([literal(section['heading']) if plain else '## '+literal(section['heading']),''])
        lines.extend([literal(section['text']),''])
    for table in spec['tables']:
        lines.extend([literal(table['title']) if plain else '## '+literal(table['title']),''])
        rows=[[c['name'] for c in table['schema']],*table['rows']]
        for i,row in enumerate(rows):
            values=[literal(_display(v)).replace('\r',' ').replace('\n',' ') for v in row]
            lines.append(('\t'.join(values)) if plain else '| '+' | '.join(values)+' |')
            if i==0 and not plain:lines.append('| '+' | '.join(['---']*len(row))+' |')
        lines.append('')
    if spec['source_refs']:lines.extend(['Sources',*(literal(ref) for ref in spec['source_refs']),''])
    return '\n'.join(lines).encode('utf-8')


def _charts(spec,font_path=None,*,combined=False):
    import matplotlib
    matplotlib.use('Agg',force=True)
    matplotlib.rcParams.update({'text.usetex':False,'text.parse_math':False})
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_agg import FigureCanvasAgg
    from matplotlib.font_manager import FontProperties
    def label(value):return _display(value).replace('\t',' ').replace('\r',' ').replace('\n',' ')
    # Agg caches FT2Font objects and keeps their files open. The host-selected,
    # validated font has the worker/image lifetime; a temporary subset filename
    # cannot be deleted reliably on Windows. PNGs contain pixels, not font bytes.
    prop=FontProperties(fname=str(font_path)) if font_path else FontProperties(family='DejaVu Sans')
    tables={t['id']:t for t in spec['tables']};outputs=[]
    count=len(spec['charts'])
    if not count:raise ValueError('PNG output requires at least one fixed chart.')
    fig=Figure(figsize=(10,4*count),dpi=120,layout='constrained') if combined else None
    for n,chart in enumerate(spec['charts']):
        current=fig if combined else Figure(figsize=(8,4),dpi=120,layout='constrained')
        FigureCanvasAgg(current);axis=current.add_subplot(count,1,n+1) if combined else current.add_subplot(111)
        table=tables[chart['table_id']];names=[c['name'] for c in table['schema']]
        xs=[label(r[names.index(chart['x'])]) for r in table['rows']]
        ys=[float(number(r[names.index(chart['y'])])) for r in table['rows']]
        if chart['type']=='pie':axis.pie(ys,labels=xs,textprops={'fontproperties':prop})
        else:
            if chart['type']=='bar':axis.bar(range(len(xs)),ys,color='#2864a0')
            else:axis.plot(range(len(xs)),ys,color='#2864a0',marker='o' if len(xs)<=30 else None)
            step=max(1,(len(xs)+19)//20);ticks=list(range(0,len(xs),step))
            axis.set_xticks(ticks,[xs[i] for i in ticks],rotation=30,ha='right',fontproperties=prop)
            axis.set_ylabel(label(chart['y']),fontproperties=prop)
        axis.set_title(label(chart['title']),fontproperties=prop)
        if not combined:
            output=io.BytesIO();current.savefig(output,format='png');outputs.append(output.getvalue());current.clear()
    if combined:
        output=io.BytesIO();fig.savefig(output,format='png');outputs=[output.getvalue()];fig.clear()
    return outputs


def _docx(spec,font_bytes,font_path=None):
    from docx import Document
    from docx.shared import Inches,Pt
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    document=Document();section=document.sections[0]
    section.top_margin=section.bottom_margin=Inches(.75);section.left_margin=section.right_margin=Inches(.75)
    for style_name in ('Normal','Title','Heading 1','Heading 2'):
        style=document.styles[style_name];style.font.name='AgentGuardReport' if font_bytes else 'Calibri'
        if style_name=='Normal':style.font.size=Pt(10)
        fonts=style.element.get_or_add_rPr().get_or_add_rFonts();fonts.set(qn('w:eastAsia'),style.font.name)
    document.add_heading(spec['title'],0)
    for section in spec['sections']:
        if section['heading']:document.add_heading(section['heading'],1)
        for paragraph in section['text'].split('\n'):document.add_paragraph(paragraph)
    for data in spec['tables']:
        document.add_heading(data['title'],1);table=document.add_table(rows=1,cols=len(data['schema']));table.style='Light Shading Accent 1'
        header=OxmlElement('w:tblHeader');table.rows[0]._tr.get_or_add_trPr().append(header)
        for cell,column in zip(table.rows[0].cells,data['schema']):cell.text=column['name']
        for values in data['rows']:
            row=table.add_row()
            for cell,value in zip(row.cells,values):cell.text=_display(value)
    if spec['charts']:
        for chart in _charts(spec,font_path):document.add_picture(io.BytesIO(chart),width=Inches(6))
    if spec['source_refs']:
        document.add_heading('Sources',1)
        for ref in spec['source_refs']:document.add_paragraph(ref)
    if font_bytes:
        from docx.opc.part import Part
        from docx.opc.packuri import PackURI
        from docx.opc.constants import RELATIONSHIP_TYPE as RT
        from docx.oxml import parse_xml
        from docx.opc.oxml import serialize_part_xml
        font_table=document.part.part_related_by(RT.FONT_TABLE)
        key=uuid.UUID(bytes=hashlib.sha256(font_bytes).digest()[:16]);mask=key.bytes[::-1];obfuscated=bytearray(font_bytes)
        for i in range(min(32,len(obfuscated))):obfuscated[i]^=mask[i%16]
        part=Part(PackURI('/word/fonts/report.odttf'),'application/vnd.openxmlformats-officedocument.obfuscatedFont',bytes(obfuscated),document.part.package)
        rel=font_table.relate_to(part,'http://schemas.openxmlformats.org/officeDocument/2006/relationships/font')
        font=OxmlElement('w:font');font.set(qn('w:name'),'AgentGuardReport')
        embed=OxmlElement('w:embedRegular');embed.set(qn('r:id'),rel);embed.set(qn('w:fontKey'),'{'+str(key).upper()+'}')
        font.append(embed)
        # python-docx 1.2 loads fontTable as an opaque OPC Part, not XmlPart.
        # Preserve its existing payload and relationships while adding our entry.
        font_xml=parse_xml(font_table.blob);font_xml.append(font)
        font_table._blob=serialize_part_xml(font_xml)
    output=io.BytesIO();document.save(output);return output.getvalue()


def _pdf(spec,font_bytes,font_path=None):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,LongTable,TableStyle,Image
    face='Helvetica'
    if font_bytes:
        face='AG'+hashlib.sha256(font_bytes).hexdigest()[:16];pdfmetrics.registerFont(TTFont(face,io.BytesIO(font_bytes)))
    style=ParagraphStyle('body',fontName=face,fontSize=10,leading=15,wordWrap='CJK',spaceAfter=8)
    heading=ParagraphStyle('heading',parent=style,fontSize=14,leading=20,spaceBefore=12,spaceAfter=10)
    title=ParagraphStyle('title',parent=style,fontSize=20,leading=27,spaceAfter=18)
    def para(text,kind=style):return Paragraph(escape(text).replace('\n','<br/>'),kind)
    story=[para(spec['title'],title)]
    for section in spec['sections']:
        if section['heading']:story.append(para(section['heading'],heading))
        for paragraph in section['text'].split('\n'):story.append(para(paragraph))
    width=A4[0]-108
    for table in spec['tables']:
        if len(table['schema'])>12:raise ValueError('PDF supports up to 12 columns; select a narrower table.')
        story.append(para(table['title'],heading))
        rows=[[para(c['name']) for c in table['schema']]]
        rows.extend([[para(_display(v)) for v in row] for row in table['rows']])
        grid=LongTable(rows,colWidths=[width/len(table['schema'])]*len(table['schema']),repeatRows=1,hAlign='LEFT')
        grid.setStyle(TableStyle([('VALIGN',(0,0),(-1,-1),'TOP'),('BACKGROUND',(0,0),(-1,0),colors.HexColor('#e9eff6')),
            ('GRID',(0,0),(-1,-1),.25,colors.HexColor('#c7d0dc')),('LEFTPADDING',(0,0),(-1,-1),5),('RIGHTPADDING',(0,0),(-1,-1),5)]))
        story.extend([grid,Spacer(1,12)])
    if spec['charts']:
        for raw in _charts(spec,font_path):story.append(Image(io.BytesIO(raw),width=width,height=width/2))
    if spec['source_refs']:
        story.append(para('Sources',heading));story.extend(para(ref) for ref in spec['source_refs'])
    output=io.BytesIO();SimpleDocTemplate(output,pagesize=A4,rightMargin=54,leftMargin=54,topMargin=48,bottomMargin=48,
        title=spec['title'],author='AgentGuard',pageCompression=1).build(story)
    return output.getvalue()


def _xlsx(spec,font_path=None):
    from openpyxl import Workbook
    from openpyxl.styles import Font,PatternFill,Alignment
    from openpyxl.drawing.image import Image
    if len(spec['tables'])>19:raise ValueError('XLSX supports 19 data tables plus its report sheet.')
    workbook=Workbook();report=workbook.active;report.title='Report';report.append([escape_cell(spec['title'])])
    for section in spec['sections']:report.append([escape_cell(section['heading'])]);report.append([escape_cell(section['text'])])
    for ref in spec['source_refs']:report.append([escape_cell(ref)])
    seen={'report'}
    for index,table in enumerate(spec['tables']):
        name=''.join('_' if c in '[]:*?/\\' else c for c in table['title'])[:31].strip("'") or 'Table'
        candidate=name;suffix=1
        while candidate.casefold() in seen:suffix+=1;candidate=name[:26]+'_'+str(suffix)
        seen.add(candidate.casefold());sheet=workbook.create_sheet(candidate)
        sheet.append([escape_cell(c['name']) for c in table['schema']]);sheet.freeze_panes='A2'
        for values in table['rows']:
            converted=[]
            for column,value in zip(table['schema'],values):
                if value is None:converted.append(None)
                elif type(value) is dict:converted.append('UNKNOWN')
                elif column['type']=='number':
                    numeric=number(value)
                    # OpenXML strings are literal here; a validated high-precision
                    # decimal must not gain an apostrophe or lose significant digits.
                    converted.append(float(numeric) if len(numeric.as_tuple().digits)<=15 and abs(numeric)<=Decimal('1e100') else value)
                elif column['type']=='datetime':
                    parsed=_temporal(value)
                    converted.append(parsed if getattr(parsed,'tzinfo',None) is None else escape_cell(value))
                else:converted.append(escape_cell(value) if type(value) is str else value)
            sheet.append(converted)
        for cells in sheet.iter_rows():
            for cell in cells:
                cell.font=Font(name='Noto Sans SC',size=10);cell.alignment=Alignment(vertical='top',wrap_text=True)
                if cell.row==1:cell.font=Font(name='Noto Sans SC',size=10,bold=True);cell.fill=PatternFill('solid',fgColor='E9EFF6')
                elif table['schema'][cell.column-1]['type']=='number' and cell.data_type=='n':cell.number_format='0.00############'
                elif cell.is_date:cell.number_format='hh:mm:ss' if isinstance(cell.value,time) else 'yyyy-mm-dd' if type(cell.value) is date else 'yyyy-mm-dd hh:mm:ss'
        sheet.auto_filter.ref=sheet.dimensions
        from openpyxl.utils import get_column_letter
        for i in range(1,len(table['schema'])+1):sheet.column_dimensions[get_column_letter(i)].width=24
    report.column_dimensions['A'].width=90
    for row in report:
        for cell in row:cell.alignment=Alignment(wrap_text=True,vertical='top')
    if spec['charts']:
        start=report.max_row+3
        for n,raw in enumerate(_charts(spec,font_path)):
            image=Image(io.BytesIO(raw));image.width=768;image.height=384
            report.add_image(image,'A'+str(start+22*n))
    output=io.BytesIO();workbook.save(output);return output.getvalue()


def render_document(format,spec,*,font_path=None):
    """Render a strict, host-resolved spec into one real office file (<=10MiB)."""
    if type(format) is not str or format not in MIMES:raise ValueError('Unsupported fixed output format.')
    validate_spec(spec)
    if format=='json':content=json.dumps(spec,ensure_ascii=False,sort_keys=True,allow_nan=False,indent=2).encode('utf-8')
    elif format in ('md','txt'):content=_markdown(spec,plain=format=='txt')
    elif format=='csv':
        if len(spec['tables'])!=1:raise ValueError('CSV requires exactly one table.')
        stream=io.StringIO(newline='');writer=csv.writer(stream)
        writer.writerow([escape_cell(c['name']) for c in spec['tables'][0]['schema']])
        for row in spec['tables'][0]['rows']:
            writer.writerow([str(number(v)) if column['type']=='number' and v is not None and type(v) is not dict
                else escape_cell(_display(v)) for column,v in zip(spec['tables'][0]['schema'],row)])
        content=stream.getvalue().encode('utf-8-sig')
    elif format=='xlsx':
        if spec['charts']:_font(spec,font_path)
        content=_xlsx(spec,font_path)
    else:
        font_bytes=_font(spec,font_path)
        content=_docx(spec,font_bytes,font_path) if format=='docx' else _pdf(spec,font_bytes,font_path) if format=='pdf' else _charts(spec,font_path,combined=True)[0]
    if not 0<len(content)<=OUTPUT_BYTES:raise ValueError('Generated office output exceeds 10MiB.')
    return {'content':content,'mime':MIMES[format]}

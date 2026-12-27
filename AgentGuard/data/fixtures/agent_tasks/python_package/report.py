from calculation import total
from formatting import currency

def report(values):
    return '总计?：' + currency(total(values))

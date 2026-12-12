"""Local, language-aware passage ranking. No source uploads or embedding calls."""
from __future__ import annotations

from collections import Counter
import math
import ast
import re
from pathlib import PurePosixPath

# Equivalents for behavior words, including the vocabulary commonly used in code.
_GROUPS = (
    "generic default smoke general global fallback عمومی",
    "block blocks blocking prevent guard required deny reject active مانع",
    "corruption corrupt malformed invalid broken damaged خراب",
    "fresh verified verify verification freshness approved passing تایید",
    "status state condition result outcome وضعیت",
    "cache cached caching حافظه",
    "verify verification verified verifying freshness validate validation تایید بررسی",
    "digest fingerprint hash checksum sha256 هش",
    "current active live valid جاری فعلی",

    "permission role access authorization مجوز دسترسی",
    "choose chooses select selection choose pick limit cap threshold boundary انتخاب",
    "number count maximum limit cap upper quantity تعداد سقف حداکثر",
    "discovery discover lookup search find جستجو یافتن",
    "hint suggestion next advice prompt guide راهنما پیشنهاد",
    "shorten shortened truncation truncate budget trim clip کوتاه برش",
    "alias aliases pointer link latest reference shortcut اشاره‌گر میانبر",
    "attempt retry retries tries تلاش",
    "receipt receipts گواهی رسید",
    "read load reader parse fetch خواندن بارگذاری",
    "change edit modified mutation update تغییر ویرایش",
    "plan plans planning برنامه طرح",
    "rendering render renderer display visualization atlas show نمایش نقشه",
    "impact affected dependency downstream اثر تاثیر",
    "identity identifier key id signature شناسه",
    "fallback alternative default جایگزین پیشفرض",
    "test tests assertions pytest آزمون تست",
    "record saved persisted storage store save write ثبت ذخیره",
    "delta incremental diff changes changed differences اختلاف",
    "publish publication published commit atomic انتشار",
    "staging staged stage temporary temp tmp مرحله",
    "task tasks job وظیفه کار",
    "rollback reverse undo compensate بازگشت",
    "timer duration deadline expiry timeout clock seconds time زمان ثانیه مهلت",
    "invoice billing balance payment price fee هزینه پرداخت",
    "stale retired expired obsolete inactive منقضی",
    "cancelled canceled cancel لغو",
    "error exception failure fail failed failure خطا",
    "session login authentication token ورود نشست",
    "caller consumer uses usage call فراخوان مصرف",
    "startup initialize init boot شروع",
    "transaction atomic atomicity تراکنش",
)
_WORDS={w:set(g.split()) for g in _GROUPS for w in g.split()}
_SKIP=set(("why how where does can with should would does did the which and its any this choose what when stop get are use for from about who that have task-specific specific "
           "را در چه که کجا کدام می با چه آیا است شده چطور و از به برای را این").split())
_TOKEN=re.compile(r"[^\W_]+",re.UNICODE)
_CAMEL=re.compile("([a-z])([A-Z])")

def words(s: str) -> set[str]:
    return {w for w in _TOKEN.findall(_CAMEL.sub(r"\1 \2",s).casefold()) if len(w)>1 and w not in _SKIP}

def concepts(query: str):
    buckets={}
    for word in sorted(words(query)):
        normal=word[:-1] if len(word)>4 and word.endswith("s") else word
        group=_WORDS.get(word) or _WORDS.get(normal) or {word,normal}
        key=tuple(sorted(group))
        buckets.setdefault(key,set()).update((word,normal))
    return [(set(g),exact) for g,exact in buckets.items()]

def signals(query,lines):
    groups=concepts(query)
    if not groups:
        return [],[]
    wc=Counter()
    ix={}
    for i,(terms,_) in enumerate(groups):
        for t in terms:
            ix.setdefault(t,set()).add(i)
    hits=[]
    for raw in lines:
        terms=words(raw)
        ids={i for t in terms if t in ix for i in ix[t]}
        wc.update(ids)
        hits.append({i:1.0 if terms & groups[i][1] else .73 for i in ids})
    weights=[min(4.6,math.log(1+len(lines)/(wc[i]+1))) for i in range(len(groups))]
    return hits,weights

def rank_files(request: str, texts: dict[str,str], production: set[str]):
    """Prioritize a file containing several concepts close together over incidental mentions."""
    groups=concepts(request)
    if not groups:
        return []
    rows=[]
    for name in sorted(production):
        src=texts.get(name,"")
        if len(src)<1800:
            continue
        lines=src.splitlines()
        path=words(name)
        in_path={i for i,(g,_) in enumerate(groups) if g & path}
        hits,_=signals(request,lines)
        total=Counter(i for row in hits for i in row)
        if not total:
            continue
        best=0
        # Strong compounds (e.g. retry_limit) usually beat English paragraphs.
        compound=0
        for symbol in set(re.findall(r"\b[A-Za-z_]\w{3,}\b",src)):
            if "_" not in symbol: continue
            tokens=words(symbol)
            support_words=[i for i,(g,_) in enumerate(groups) if g & tokens]
            if len(support_words)>1:
                compound=max(compound,sum(2 if tokens & groups[i][1] else 1.6 for i in support_words))
        decisions=0
        for j,h in enumerate(hits):
            if len(h)>1 and re.search(r"(?:[<>]=?|\bif\b|\bmin\(|\bmax\()",lines[j]):
                decisions=max(decisions,len(h))
        exact=sum(any(t in words(name) for t in exact) for _,exact in groups)
        density=sum(min(1.0,v*90/len(lines)) for v in total.values())
        for j,row in enumerate(hits):
            if not row: continue
            nearby=set().union(*hits[max(0,j-5):j+6])
            best=max(best, 1.7*len(nearby)+sum(row.values())+.45*len(row))
        support=sum(min(2, math.log1p(c)) for c in total.values())
        if len(set(total)|in_path)>=2:
            rows.append((best+support+21.0*len(in_path)+4*density+compound*2+exact+2.5*decisions,name))
    return sorted(rows,key=lambda t:(-t[0],t[1]))

def rank_spans(request: str,lines: list[str]):
    """High-density excerpts with explicit source locators and no synthetic text."""
    hits,weights=signals(request,lines)
    if not hits:
        return []
    # A line in a predicate, assignment or return carries more evidence than a prose mention.
    ranked=[]
    small={}
    scope={}
    markup=set()
    functions={}
    try:
        tree=ast.parse("\n".join(lines))
    except (ValueError,SyntaxError,RecursionError):
        tree=None
    if tree:
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                start,end=node.lineno,node.end_lineno
                functions[node.name]=(start,end)
                for i in range(start,end+1):
                    scope[i]=node.name
                    if end-start<=27: small[i]=(start,end)
            if isinstance(node,ast.Constant) and isinstance(node.value,str) and node.end_lineno-node.lineno>60:
                markup.update(range(node.lineno,node.end_lineno+1))
    main=concepts(request)
    strengths=[]
    for j,raw in enumerate(lines):
        value=0.0
        for name in re.findall(r"\b[A-Za-z_]\w*_[A-Za-z0-9_]+\b",raw):
            terms=words(name)
            relevance=[i for i,(g,_) in enumerate(main) if terms&g]
            if len(relevance)>1:
                value=max(value,sum(weights[i] for i in relevance))
        strengths.append(value)
    for j,hit in enumerate(hits):
        if not hit:
            continue
        line=lines[j].strip()
        nearby=set().union(*hits[max(0,j-5):j+6])
        direct=sum(weights[i]*m for i,m in hit.items())
        score=direct*(1+.36*(len(hit)-1))+.32*sum(weights[i] for i in nearby)
        if re.match(r"if |elif |return |except |raise |.*? = |.*?\[.*?\] =",line):
            score*=1.18
        if line.startswith(("#","//","*")):
            score*=.80
        if j>0 and " " in line and line.count(" ")>14: score*=.65
        if "</" in line or "=>" in line or "{" in line and "}" in line and ":" not in line: score*=.64
        if " = " in line and any(t in line for t in ["get(", "load", "read","save","write","json"]):
            score*=1.18
        score+=strengths[j]*1.7
        if j+1 in markup: score*=.18
        if j+1 in small: score*=1.32
        ranked.append((score,j))
    ranked.sort(key=lambda pair:(-pair[0],pair[1]))
    # Also inspect short helpers called by a strong match and the conditions
    # using the same local result. Keep each range atomically expandable.
    for score,j in ranked[:8]:
        for ident in re.findall(r"([a-zA-Z_]\w+)\(","\n".join(lines[max(0,j-4):j+5])):
            if ident in functions:
                start,end=functions[ident]
                if end-start<=27:
                    if any(words(ident)&(exact|{e+"s" for e in exact}) for _,exact in main):
                        ranked.append((score*1.06,start-1))
                    elif ident+"(" in lines[j]:
                        ranked.append((score*.88,start-1))
    ranked.sort(key=lambda pair:(-pair[0],pair[1]))
    # Expand from an informative variable to its other assignments and
    # conditions in the same lexical scope. Favor close readers over far uses.
    anchors=[x for x in ranked if x[1]+1 not in small][:7]
    for pos,(value,j) in enumerate(anchors):
        owner=scope.get(j+1)
        if not owner or j+1 in markup: continue
        ids=set(re.findall(r"\b[a-zA-Z][a-zA-Z0-9]*_\w+\b",lines[j]))
        important={x for x in ids if any(words(x)&terms for terms,_ in main)}
        for i in range(max(0,j-45),min(len(lines),j+46)):
            if scope.get(i+1)!=owner or i==j: continue
            same=any(x in lines[i] for x in important)
            if same or (abs(i-j)<22 and hits[i] and len(hits[i])>=2):
                ranked.append((value*(.94 if same else .65),i))
        start,end=functions[owner]
        if pos<3 and end-start<200 and start<j-15:
            ranked.append((value*.69,start+9))
    ranked.sort(key=lambda pair:(-pair[0],pair[1]))
    spans=[]
    for score,j in ranked:
        if len(spans)>=18: break
        if any(a<=j+1<=b for a,b,_ in spans): continue
        a,b=small.get(j+1,(max(1,j+1-6),min(len(lines),j+1+11)))
        for start,end,_ in spans:
            if end<j+1: a=max(a,end+1)
            if start>j+1: b=min(b,start-1)
        spans.append((a,b,score))
    return spans

def focus_body(path: str,text: str,query: str) -> str | None:
    """Offer a source slice that starts after imports. The line numbers are literal.

    Only strip a contiguous preamble. Preserve aliases, dynamic imports, wildcard
    imports, decorators, constants, assertions, controls and all implementation lines.
    """
    if re.search(r"import|require|dependency|binding|module|package|namespace|loader|ماژول|وابست|بسته|بارگذاری",query,re.I):
        return None
    lines=text.splitlines()
    first=0
    if path.endswith(".py") and 2<len(lines)<250:
        try:
            statements=ast.parse(text).body
        except (ValueError,SyntaxError,RecursionError):
            return None
        for node in statements:
            if not isinstance(node,(ast.Import,ast.ImportFrom)):
                break
            if any(a.asname or a.name=="*" for a in node.names) or getattr(node,"module","")=="__future__":
                return None
            if node.lineno!=node.end_lineno or not re.fullmatch(
                r"(?:from [\w.]+ )?import [\w., ]+", lines[node.lineno-1].strip()
            ):
                return None
            first=node.end_lineno
    elif path.endswith(".php") and lines and lines[0].strip()=="<?php":
        for i,line in enumerate(lines[1:],1):
            if not line.strip(): continue
            if not re.fullmatch(r"(?:use|namespace)\s+[A-Za-z0-9_\\]+;|require_once\s+__DIR__\s*\.\s*'[^']+';",line.strip()):
                break
            first=i+1
    if first:
        while first<len(lines) and not lines[first].strip(): first+=1
        if first<len(lines):
            return f"@ {path}:{first+1}-{len(lines)}\n"+"\n".join(lines[first:])+"\n"
    return None

"""Derive a private Elsevier review draft from the canonical IEEE source."""
from pathlib import Path
s=Path('paper.tex').read_text()
def replace(a,b):
    global s
    if s.count(a)!=1: raise ValueError(a)
    s=s.replace(a,b)
replace(r'\documentclass[10pt,journal,compsoc]{IEEEtran}',r'\documentclass[final,5p,twocolumn,numbers]{elsarticle}')
replace(r'\begin{document}',r'''\journal{Computers \& Security --- confidential author review}
\begin{document}
\makeatletter
\def\ps@pprintTitle{\let\@oddhead\@empty\let\@evenhead\@empty
\def\@oddfoot{\footnotesize Confidential author review copy --- not submitted\hfil\thepage}\let\@evenfoot\@oddfoot}
\makeatother
\begin{frontmatter}''')
replace(s[s.index(r'\author{'):s.index(r'\begin{abstract}')],r'''\author{Private research draft for author verification}
''')
replace(r'\begin{IEEEkeywords}',r'\begin{keyword}')
replace(r'\end{IEEEkeywords}}',r'\end{keyword}')
replace(r'\maketitle',r'\end{frontmatter}')
replace(r'\IEEEPARstart{A}{n}', 'An')
replace(r'\section*{Acknowledgments}',r'\section*{Declaration of generative AI and AI-assisted technologies in the manuscript preparation process}')
s=s.replace(r"\centering\footnotesize",r"\centering\footnotesize\setlength{\tabcolsep}{3pt}")
replace(r"\IEEEdisplaynontitleabstractindextext","")
replace(r"\newpage","")
replace_text=r'''\section*{Declaration of generative AI and AI-assisted technologies in the manuscript preparation process}'''
assert s.split(replace_text)[1]==Path('paper.tex').read_text().split(r'\section*{Acknowledgments}')[1]
Path('computers-security.tex').write_text(s)

# latexmk runs pdflatex as many times as needed for the table of contents.
$pdf_mode = 1;
$pdflatex = 'pdflatex -interaction=nonstopmode -halt-on-error %O %S';

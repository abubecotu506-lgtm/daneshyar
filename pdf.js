export async function extractPdf(file){
  if(file.size>10*1024*1024)throw Error('حجم PDF باید حداکثر ۱۰ مگابایت باشد.');
  const [pdfjs,worker]=await Promise.all([import('pdfjs-dist'),import('pdfjs-dist/build/pdf.worker.min.mjs?url')]);pdfjs.GlobalWorkerOptions.workerSrc=worker.default;
  const task=pdfjs.getDocument({data:new Uint8Array(await file.arrayBuffer()),isEvalSupported:false});
  try{const pdf=await task.promise;const parts=[];let size=0;const n=Math.min(pdf.numPages,40);for(let i=1;i<=n&&size<12000;i++){const page=await pdf.getPage(i);const data=await page.getTextContent();const content=data.items.map(x=>('str'in x?x.str+(x.hasEOL?'\n':' '):'')).join('').trim();page.cleanup();if(content){parts.push(`صفحه ${i}:\n${content}`);size+=content.length}}
    let output=parts.join('\n\n');if(!output.trim())throw Error('متن قابل استخراج پیدا نشد؛ PDF تصویری به OCR نیاز دارد.');const truncated=output.length>12000||pdf.numPages>n;return {text:output.slice(0,12000),truncated,pages:pdf.numPages};
  }finally{await task.destroy()}
}

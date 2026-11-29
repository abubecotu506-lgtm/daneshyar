// Native OOXML slide transition and click-build. Shape IDs come from generated cNvPr names.
// Structure was checked against PowerPoint-authored timing examples; runtime support varies.
export function decorateSlide(xml,mode){
  if(mode==='none')return xml;
  const close='</p:sld>';if(!xml.includes(close))throw Error('ساختار اسلاید نامعتبر است.');
  const transition='<p:transition spd="med" advClick="1"><p:fade/></p:transition>';
  let timing='';
  if(mode==='build'){
    const ids=new Map();for(const match of xml.matchAll(/<p:cNvPr\b[^>]*>/g)){const tag=match[0];const id=tag.match(/\bid="(\d+)"/)?.[1], name=tag.match(/\bname="([^"]+)"/)?.[1];if(id&&name)ids.set(name,id)}
    const groups=[];for(let i=0;i<5;i++){const dot=ids.get(`dy-dot-${i}`),bullet=ids.get(`dy-bullet-${i}`);if(dot&&bullet)groups.push([dot,bullet]);}
    if(groups.length){let id=3;const builds=[];let steps='';for(const group of groups){const step=id++, inner=id++;let effects='';for(let j=0;j<group.length;j++){const shape=group[j],effect=id++,behaviour=id++;builds.push(`<p:bldP spid="${shape}" grpId="0"/>`);effects+=`<p:par><p:cTn id="${effect}" presetID="1" presetClass="entr" presetSubtype="0" fill="hold" grpId="0" nodeType="${j===0?'clickEffect':'withEffect'}"><p:stCondLst><p:cond delay="0"/></p:stCondLst><p:childTnLst><p:set><p:cBhvr><p:cTn id="${behaviour}" dur="1" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn><p:tgtEl><p:spTgt spid="${shape}"/></p:tgtEl><p:attrNameLst><p:attrName>style.visibility</p:attrName></p:attrNameLst></p:cBhvr><p:to><p:strVal val="visible"/></p:to></p:set></p:childTnLst></p:cTn></p:par>`}steps+=`<p:par><p:cTn id="${step}" fill="hold"><p:stCondLst><p:cond delay="indefinite"/></p:stCondLst><p:childTnLst><p:par><p:cTn id="${inner}" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst><p:childTnLst>${effects}</p:childTnLst></p:cTn></p:par></p:childTnLst></p:cTn></p:par>`}
      timing=`<p:timing><p:tnLst><p:par><p:cTn id="1" dur="indefinite" restart="never" nodeType="tmRoot"><p:childTnLst><p:seq concurrent="1" nextAc="seek"><p:cTn id="2" dur="indefinite" nodeType="mainSeq"><p:childTnLst>${steps}</p:childTnLst></p:cTn><p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst><p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst></p:seq></p:childTnLst></p:cTn></p:par></p:tnLst><p:bldLst>${builds.join('')}</p:bldLst></p:timing>`;
    }
  }
  return xml.replace(close,transition+timing+close);
}
export async function decoratePptx(buffer,mode){if(mode==='none')return buffer;const {default:JSZip}=await import('jszip');const zip=await JSZip.loadAsync(buffer);const slides=Object.keys(zip.files).filter(x=>/^ppt\/slides\/slide\d+\.xml$/.test(x));if(!slides.length)throw Error('هیچ اسلایدی پیدا نشد.');for(const path of slides){const xml=await zip.file(path).async('string');zip.file(path,decorateSlide(xml,mode))}return zip.generateAsync({type:'arraybuffer',compression:'DEFLATE'});}

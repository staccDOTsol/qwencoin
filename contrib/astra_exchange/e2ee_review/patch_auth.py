"""Exact-anchor web.py-only patch for pinned v8 and its non-overlapping exchange patch.
Usage: python patch_auth.py INPUT_WEB_PY OUTPUT_WEB_PY
May prepare a separate output file; asks for no production or git changes.
"""
from pathlib import Path
import sys

def patch(src):
    def replace(a,b):
        nonlocal src
        if src.count(a)!=1: raise ValueError('unexpected v8 anchor: '+repr(a[:90]))
        src=src.replace(a,b)
    replace('''      var pid=h2b(obj.id),sig=h2b(obj.sig),seqB=new Uint8Array(8),sv=BigInt(obj.seq||0);
      for(var i=7;i>=0;i--){seqB[i]=Number(sv&255n);sv>>=8n;}
      var msg=cat(u8('qwg/post'),pid,seqB,sha256(u8(obj.text||'')));
      return schnorrVerify(pid,sig,msg);''','''      if(typeof obj.id!=='string'||!/^[0-9a-f]{64}$/.test(obj.id)
          ||typeof obj.sig!=='string'||!/^[0-9a-f]{128}$/.test(obj.sig)
          ||typeof obj.text!=='string'||obj.text.length>1048576)return false;
      var has=function(k){return Object.prototype.hasOwnProperty.call(obj,k);};
      var ins=function(s){return typeof s==='string'&&/^[a-f0-9]{64}i[0-9]{1,5}$/.test(s);};
      if((has('re')&&!ins(obj.re))||(has('att')&&(!Array.isArray(obj.att)||obj.att.length<1||obj.att.length>4||!obj.att.every(ins))))return false;
      var s=obj.seq;
      if((typeof s==='number'&&(!Number.isSafeInteger(s)||s<0))
          ||(typeof s!=='number'&&(typeof s!=='string'||!/^([0-9]{1,20})$/.test(s))))return false;
      var pid=h2b(obj.id),sig=h2b(obj.sig),seqB=new Uint8Array(8),sv=BigInt(s);
      if(sv<0n||sv>18446744073709551615n)return false;
      for(var i=7;i>=0;i--){seqB[i]=Number(sv&255n);sv>>=8n;}
      var ext=has('re')||has('att');
      var msg=cat(u8(ext?'qwg/post2':'qwg/post'),pid,seqB,sha256(u8(obj.text)));
      if(ext)msg=cat(msg,sha256(u8(obj.re||'')),sha256(u8((obj.att||[]).join(','))));
      return schnorrVerify(pid,sig,msg);''')
    replace('''  /* BIP340 OTC Order Signing (matches superchain.otc_canonical_msg bit-for-bit) */''','''  function decryptSigned(secHex,obj){
    if(!verifyPostJson(obj))throw new Error('No valid signed message');
    var s=obj.text.trim(), prefix=s.slice(0,8);
    if(prefix!=='QWG-DM1:'&&prefix!=='QWG-GC1:')throw new Error('Unsupported encrypted message');
    var env=JSON.parse(u8s(b64d(s.slice(8))));
    if(!env||env.v!==1||env.t!==(prefix==='QWG-DM1:'?'dm':'gc')||env.from!==obj.id)
      throw new Error('Encrypted message sender does not match signed author');
    var dec=decryptEnv(secHex,s);return dec;
  }
  /* BIP340 OTC Order Signing (matches superchain.otc_canonical_msg bit-for-bit) */''')
    replace('decryptEnv:decryptEnv,signPostMsg:signPostMsg,','decryptEnv:decryptEnv,decryptSigned:decryptSigned,signPostMsg:signPostMsg,')
    replace('''      var dec=QWG_E2EE.decryptEnv(secHex,el.getAttribute('data-e2ee-env'));
      el.classList.add('unlocked');
      el.innerHTML='<div style="font-size:11px;font-weight:800;color:var(--ok);margin-bottom:4px">🔓 DECRYPTED (''','''      var signed=JSON.parse(el.getAttribute('data-e2ee-signed')||'null');
      if(!signed||signed.text.trim()!==el.getAttribute('data-e2ee-env')||signed.id!==el.getAttribute('data-e2ee-author'))return;
      var dec=QWG_E2EE.decryptSigned(secHex,signed);
      el.classList.add('unlocked');
      el.innerHTML='<div style="font-size:11px;font-weight:800;color:var(--ok);margin-bottom:4px">🔓 VERIFIED MESSAGE (''')
    start='''      var raw=decIn.value.trim(),sigHtml='';'''
    end='''      decOut.innerHTML=sigHtml+'''
    a=src.index(start);b=src.index(end,a)
    src=src[:a]+'''      var raw=decIn.value.trim();
      if(raw.length>1100000||raw.charAt(0)!=='{')throw new Error('Paste signed qwg JSON, not bare ciphertext');
      var res=QWG_E2EE.decryptSigned(sec,JSON.parse(raw));
      var sigHtml='<div style="font-size:12px;margin-bottom:6px;color:var(--ok)">✓ Signed author verified · '+escH(res.from.slice(0,16))+'…</div>';
'''+src[b:]
    replace('''  var st=document.getElementById('x-e2ee-studio');if(!st)return;''','''  var st=document.getElementById('x-e2ee-studio');
  if(!st){try{tryUnlockAll(sessionStorage.getItem('qwg-e2ee-sec')||'');}catch(ex){}return;}''')
    replace('    if selected and mode != "e2ee":','    if selected:')
    replace('"<h3>Encrypt</h3>"','"<h3>Legacy envelope export</h3><p class=dim>Copy to deliver manually. Group recipients apply only to this message.</p>"')
    replace('"<h3>Decrypt</h3>"','"<h3>Open signed envelope</h3>"')
    replace("id=x-e2ee-sec class=", "id=x-e2ee-sec type=password spellcheck=false class=")
    replace('placeholder=\'QWG-DM1:... / QWG-GC1:... / JSON\'',"placeholder='Signed qwg JSON'")
    replace('''                              "name": names.get(bytes.fromhex(m["id"])), "seq": int(m["seq"]), "text": m["text"], "sig": m["sig"]})
        posts.sort''','''                              "name": names.get(bytes.fromhex(m["id"])), "seq": int(m["seq"]), "text": m["text"], "sig": m["sig"]})
                if _is_e2ee(m["text"]):
                    # Preserve the exact signed reply/attachment semantics before display enrichment.
                    x = {k: m[k] for k in ("p", "op", "id", "text", "sig", "re", "att") if k in m}
                    x["seq"] = str(int(m["seq"]))  # preserve uint64 without JS float rounding
                    posts[-1]["signed_e2ee"] = x
        posts.sort''')
    replace('''        return (
            f"<div class=x-e2ee-box data-e2ee-env='{html.escape(txt, True)}'>"''','''        original = p.get("signed_e2ee")
        wrapper = html.escape(json.dumps(original, ensure_ascii=True, separators=(",", ":")), True) if original else ""
        author = html.escape(p.get("author", ""), True)
        return (
            f"<div class=x-e2ee-box data-e2ee-env='{html.escape(txt, True)}' data-e2ee-author='{author}' data-e2ee-signed='{wrapper}'>"''')
    replace("title='BIP340 Schnorr signature verified by chain consensus'","title='BIP340 Schnorr signature checked by the graph index'")
    return src

def main():
    if len(sys.argv)!=3: raise SystemExit(__doc__)
    a,b=map(Path,sys.argv[1:]); out=patch(a.read_text())
    compile(out,str(b),'exec')
    b.write_text(out)
if __name__=='__main__':main()

/* TRACE selective disclosure, v1. SHA-256 with domain separation and salted leaves.
   The root binds the tree size. No claim of authorship, timestamp, or external anchoring. */
(function (host) {
  "use strict";
  const SCHEMA="trace-disclosure/v1";
  const HEX=/^[a-f0-9]{64}$/, SALT=/^[a-f0-9]{32}$/;
  const MAX=250;
  const fields=["id","date","category","title","description","reflection","source","public"];
  const encoder=new TextEncoder();
  const toHex=bytes=>Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
  const assert=(condition,message)=>{if(!condition)throw new Error(message)};
  const sha=async str=>{
    assert(host.crypto?.subtle,"Web Crypto needs HTTPS or localhost.");
    return toHex(new Uint8Array(await host.crypto.subtle.digest("SHA-256",encoder.encode(str))));
  };
  const validRecord=r=>r&&typeof r==="object"&&fields.every(k=>k==="public"?typeof r[k]==="boolean":typeof r[k]==="string")&&r.id.length>0&&r.id.length<=80&&r.title.length>0&&r.title.length<=90&&r.description.length<=700&&r.reflection.length<=500&&r.source.length<=180&&/^2026-\d{2}-\d{2}$/.test(r.date)&&!Number.isNaN(Date.parse(r.date))&&new Date(r.date+"T00:00:00Z").toISOString().slice(0,10)===r.date&&["Build","Travel","Learn","Culture"].includes(r.category);
  // A fixed array avoids property-order ambiguities across JSON serializers.
  const canonical=r=>JSON.stringify(fields.map(k=>r[k]));
  const leaf=async(r,salt)=>sha("TRACE/leaf/v1:"+salt+":"+canonical(r));
  const parent=async(l,r)=>sha("TRACE/node/v1:"+l+":"+r);
  const seal=async(size,top)=>sha("TRACE/root/v1:"+size+":"+top);
  const randomSalt=()=>toHex(host.crypto.getRandomValues(new Uint8Array(16)));
  function checked(records){
    assert(Array.isArray(records)&&records.length>0&&records.length<=MAX,"Archive must contain 1–250 traces.");
    assert(records.every(validRecord),"An archive record is invalid.");
    assert(new Set(records.map(r=>r.id)).size===records.length,"Trace IDs must be unique.");
  }
  async function commit(records,salts){
    checked(records);
    assert(host.crypto?.getRandomValues,"Secure randomness is unavailable.");
    const copies=records.map(r=>Object.fromEntries(fields.map(k=>[k,r[k]])));
    const usedSalts=salts||copies.map(randomSalt);
    assert(Array.isArray(usedSalts)&&usedSalts.length===copies.length&&usedSalts.every(s=>typeof s==="string"&&SALT.test(s))&&new Set(usedSalts).size===copies.length,"Invalid or duplicate salts.");
    const leaves=await Promise.all(copies.map((r,i)=>leaf(r,usedSalts[i])));
    const levels=[leaves];
    while(levels.at(-1).length>1){
      const last=levels.at(-1),pairs=[];
      for(let i=0;i<last.length;i+=2)pairs.push(parent(last[i],last[i+1]||last[i]));
      levels.push(await Promise.all(pairs));
    }
    const root=await seal(copies.length,levels.at(-1)[0]);
    return {records:copies,salts:[...usedSalts],levels,root,treeSize:copies.length};
  }
  function disclose(commitment,chosenIds){
    assert(commitment&&Array.isArray(commitment.records)&&Array.isArray(chosenIds),"Invalid disclosure selection.");
    const chosen=new Set(chosenIds);
    assert(chosen.size>0&&chosen.size===chosenIds.length,"Select at least one unique trace.");
    const disclosures=[];
    commitment.records.forEach((record,index)=>{
      if(!chosen.has(record.id))return;
      assert(record.public,"A private trace cannot be disclosed without approval.");
      let pos=index;const proof=[];
      for(let depth=0;depth<commitment.levels.length-1;depth++){
        const row=commitment.levels[depth];
        const sibling=pos%2===0?Math.min(pos+1,row.length-1):pos-1;
        proof.push({side:pos%2===0?"right":"left",hash:row[sibling]});
        pos=Math.floor(pos/2);
      }
      disclosures.push({index,record:{...record},salt:commitment.salts[index],proof});
    });
    assert(disclosures.length===chosen.size,"Selection includes an unknown record.");
    return {schema:SCHEMA,treeSize:commitment.treeSize,root:commitment.root,disclosures};
  }
  async function verify(bundle,expectedRoot){
    const failure=message=>({ok:false,verified:0,error:message});
    try {
      assert(bundle&&bundle.schema===SCHEMA&&Number.isInteger(bundle.treeSize)&&bundle.treeSize>=1&&bundle.treeSize<=MAX&&typeof bundle.root==="string"&&HEX.test(bundle.root),"Invalid proof header.");
      if(expectedRoot!==undefined){assert(typeof expectedRoot==="string"&&HEX.test(expectedRoot),"Invalid reference root.");assert(bundle.root===expectedRoot,"Commitment fingerprint differs from the reference root.");}
      assert(Array.isArray(bundle.disclosures)&&bundle.disclosures.length>0&&bundle.disclosures.length<=bundle.treeSize,"Invalid disclosure count.");
      const indices=new Set(),ids=new Set();
      for(const d of bundle.disclosures){
        assert(d&&Number.isInteger(d.index)&&d.index>=0&&d.index<bundle.treeSize&&!indices.has(d.index),"Duplicate or invalid trace index.");
        assert(validRecord(d.record)&&!ids.has(d.record.id)&&typeof d.salt==="string"&&SALT.test(d.salt)&&Array.isArray(d.proof),"Invalid trace or salt.");
        indices.add(d.index);ids.add(d.record.id);
        let current=await leaf(d.record,d.salt),width=bundle.treeSize,pos=d.index,step=0;
        while(width>1){
          const p=d.proof[step++],expectedSide=pos%2===0?"right":"left";
          assert(p&&p.side===expectedSide&&typeof p.hash==="string"&&HEX.test(p.hash),"Malformed authentication path.");
          if(pos%2===0&&pos===width-1)assert(p.hash===current,"Invalid duplicated edge node.");
          current=p.side==="left"?await parent(p.hash,current):await parent(current,p.hash);
          pos=Math.floor(pos/2);width=Math.ceil(width/2);
        }
        assert(step===d.proof.length,"Unexpected authentication path length.");
        assert(await seal(bundle.treeSize,current)===bundle.root,"Trace "+(d.index+1)+" does not match the commitment.");
      }
      return {ok:true,verified:bundle.disclosures.length,root:bundle.root,treeSize:bundle.treeSize};
    } catch(error){return failure(error.message);}
  }
  host.TraceProof={commit,disclose,verify,leaf,canonical,SCHEMA};
})(globalThis);

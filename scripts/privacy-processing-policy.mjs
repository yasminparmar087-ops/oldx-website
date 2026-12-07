const DAY=86400000;
export const DELETION_CANCEL_MS=DAY;
export const EXPORT_ACCESS_MS=DAY;
export const EXPORT_ARTIFACT_MS=7*DAY;
export const DELETION_STEPS=Object.freeze(['ownedData','sharedChat','externalMedia','reconcile','auth']);
export const EXPORT_SECTIONS=Object.freeze(['profile','products','store','providers','chat']);
const date=value=>Number.isSafeInteger(value)&&value>=0;
const id=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{1,128}$/.test(value);

export const RETENTION_V1=Object.freeze({
 profile:null,savedAds:null,registration:180*DAY,product:90*DAY,draft:30*DAY,
 chat:365*DAY,presence:DAY,audit:365*DAY,caseEvidence:365*DAY,exportArtifact:EXPORT_ARTIFACT_MS
});

export const RETENTION_TRIGGERS_V1=Object.freeze({
 profile:'accountActive',savedAds:'accountActive',registration:'accountClosed',
 product:'publishedOrRenewed',draft:'draftLastActivity',chat:'conversationLastActivity',
 presence:'presenceUpdated',audit:'auditCreated',caseEvidence:'caseClosed',exportArtifact:'artifactCreated'
});

// The inventory adapter derives the trigger from the authoritative record.
// Backups are a provider target and never enter an automatic deletion pass.
export function retentionDecision({record,hold,now}={}){
 if(!record||!Object.hasOwn(RETENTION_V1,record.dataClass)||!id(record.recordId)||!date(now)||
    record.trigger!==RETENTION_TRIGGERS_V1[record.dataClass]||!date(record.triggerAt)||
    record.triggerAt>now||record.custodyReviewed!==true||
    record.dataClass==='chat'&&record.sharedRecordsReviewed!==true)
  return 'REVIEW';
 if(hold!==null){
  if(!hold||hold.dataClass!==record.dataClass||hold.recordId!==record.recordId||
     !id(hold.holdId)||!id(hold.approver)||!id(hold.reasonCode)||
     !date(hold.reviewAt)||!date(hold.expiresAt)||hold.reviewAt>hold.expiresAt||
     hold.authorized!==true)return 'REVIEW';
  // Expiry prompts a disposition review. Only a durable release removes a hold.
  return hold.reviewAt<=now||hold.expiresAt<=now?'REVIEW':'HOLD';
 }
 const period=RETENTION_V1[record.dataClass];
 return period!==null&&now-record.triggerAt>=period?'DUE':'KEEP';
}

export function anonymizeSharedChatParticipant(projection,subjectUid){
 if(!id(subjectUid)||projection?.participantUid!==subjectUid)return null;
 // Apply to a viewer projection. The underlying evidence, authorship, and
 // the other participant's authorized history are outside this update.
 return {displayName:'Deleted User'};
}

export function verifiedExternalMediaCandidate(value,uid){
 if(!value||value.ownerUid!==uid||!id(value.assetId)||!id(value.providerId)||
    typeof value.generation!=='string'||!value.generation||value.generation.length>128||
    value.ownershipVerified!==true||value.referencesVerified!==true||
    value.validReferences!==0||value.guardedDelete!==true||value.hold!==null)return null;
 const {assetId,providerId,generation}=value;
 return {assetId,providerId,generation};
}

export function projectExportSection(section,rows,fieldMap,{maxRows}){
 const fields=Object.hasOwn(fieldMap??{},section)?fieldMap[section]:null;
 const forbidden=/password|secret|token|(^|_)ip($|_)|lastip|rawip/i;
 if(!EXPORT_SECTIONS.includes(section)||!Array.isArray(fields)||!fields.length||
    new Set(fields).size!==fields.length||fields.some(field=>!id(field)||forbidden.test(field))||
    !Number.isSafeInteger(maxRows)||maxRows<1||!Array.isArray(rows)||rows.length>maxRows)return null;
 const output=[];
 for(const row of rows){
  if(!row||Object.getPrototypeOf(row)!==Object.prototype)return null;
  const values={};
  for(const field of fields){
   const value=Object.getOwnPropertyDescriptor(row,field);
   if(!value)continue;
   if(!Object.hasOwn(value,'value'))return null;
   const v=value.value;
   if(v!==null&&typeof v!=='string'&&typeof v!=='boolean'&&!Number.isFinite(v))return null;
   Object.defineProperty(values,field,{value:v,enumerable:true});
  }
  output.push(values);
 }
 return output;
}

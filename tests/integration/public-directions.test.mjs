import assert from 'node:assert/strict';
import test from 'node:test';
import {bindPublicDirections} from '../../features/marketplace/public-directions.mjs';

test('directions use only the approved currently published point and clear stale results',async()=>{
 const anchor={removeAttribute(name){delete this[name];}};
 const product={kind:'product',id:'listing',revision:1,locationLabel:'Broad area'};
 const point={kind:'product',id:'listing',revision:1,precision:'approximate',
  latitudeE6:23020000,longitudeE6:72570000};
 const contexts=[];
 let result=point;
 const directions=bindPublicDirections({anchor,kind:'product',translate:key=>key,
  readPublicLocation:(scope,{signal})=>{contexts.push({scope,signal});return result;}});
 assert.equal(anchor.hidden,true);
 await directions.setScope(product);
 const url=new URL(anchor.href);
 assert.equal(url.origin,'https://www.google.com');
 assert.equal(url.pathname,'/maps/dir/');
 assert.deepEqual(Object.fromEntries(url.searchParams),{api:'1',destination:'23.020000,72.570000'});
 assert.equal(anchor.rel,'noopener noreferrer');
 assert.equal(anchor.textContent,'market.maps.approximate');
 assert.deepEqual(contexts[0].scope,{kind:'product',id:'listing',revision:1});

 for(const bad of [{...point,latitudeE6:23020001},{...point,longitudeE6:180010000},
  {...point,id:'another'},{...point,privateAddress:'omitted'},{...point,precision:'unknown'},
  {...point,latitudeE6:0,longitudeE6:0}]){
  directions.clear();
  result=bad;
  await directions.setScope(product);
  assert.equal(anchor.hidden,true);
  assert.equal(anchor.href,undefined);
 }
 directions.clear();
 let finish;
 result=new Promise(resolve=>{finish=resolve;});
 const stale=directions.setScope(product);
 await new Promise(resolve=>setImmediate(resolve));
 directions.setScope(null);
 assert.equal(contexts.at(-1).signal.aborted,true);
 finish(point);
 await stale;
 assert.equal(anchor.hidden,true);
});

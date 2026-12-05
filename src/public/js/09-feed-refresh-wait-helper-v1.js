window.waitForFeedRefresh=async function(onProgress){
 let state=await feedSafeApiRequest('/api/feeds/status'),attempts=0;
 while(state.running&&attempts<900){
  if(typeof onProgress==='function')onProgress(state);
  await new Promise(resolve=>window.setTimeout(resolve,2000));
  state=await feedSafeApiRequest('/api/feeds/status');attempts++;
 }
 if(state.running)throw new Error('Feed refresh is still running after 30 minutes. It continues on the server; you can keep using other modules.');
 if(state.lastError)throw new Error('Feed refresh failed: '+state.lastError);
 return state;
};
/* feed-refresh-wait-helper-v1 */

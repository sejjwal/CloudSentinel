// Run against an isolated demo stack only. CI supplies a one-use bootstrap account.
import { chromium } from 'playwright-core'
import { randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'

const base = process.env.E2E_URL || 'http://127.0.0.1:8080'
const password = process.env.E2E_PASSWORD
assert(password && ['localhost','127.0.0.1'].includes(new URL(base).hostname))
const browser = await chromium.launch({channel:'chrome',headless:true})
try {
 const page = await browser.newPage({viewport:{width:1440,height:1000}})
 const capture = async name => {
   if (process.env.CAPTURE_DEMO !== '1') return
   await page.waitForLoadState('networkidle')
   await page.screenshot({path:'../docs/screenshots/'+name+'.png',animations:'disabled'})
 }
 page.setDefaultTimeout(12000)
 const button = name => page.getByRole('button',{name,exact:true})
 const click = name => button(name).click()
 const label = name => page.getByLabel(name,{exact:true})
 const wait = text => page.getByText(text).first().waitFor()
 const action = async (name,path) => {
   const [r]=await Promise.all([page.waitForResponse(r=>r.url().includes('/api/'+path)&&r.request().method()!=='GET'),click(name)])
   assert(r.ok(),name+' returned '+r.status())
   console.log(name,r.status())
 }
 const signIn = async username=>{
   await button('Sign in').waitFor()
   await label('Username').fill(username)
   await label('Password').fill(password)
   await action('Sign in','auth/login')
   await wait('DEMO MODE')
 }
 const health = await (await page.request.get(base+'/api/health')).json()
 assert.equal(health.mode,'demo')
 await page.goto(base+'/overview')
 await page.reload()
 await signIn(process.env.E2E_ADMIN || 'smokeadmin')
 await button('Administration').waitFor()
 await wait('Total alerts')
 await click('Threat Monitoring')
 await action('Ingest CloudTrail','aws/cloudtrail/ingest')
 await action('Ingest GuardDuty','aws/guardduty/ingest')
 await action('Run detections','detections/run')
 await capture('threat-monitoring')
 await click('Review alerts')
 await page.locator('[aria-label="Alert list"] button').first().click()
 await capture('phase5-alerts')
 await label('New status').selectOption('Investigating')
 await action('Update status','alerts/')
 await click('Incidents')
 await click('New incident')
 await label('Choose alert').locator('option').nth(1).waitFor({state:'attached'})
 await label('Choose alert').selectOption({index:1})
 await label('Incident title').fill('Browser investigation')
 await action('Create incident','incidents')
 await label('Stage note').fill('Checking evidence')
 await action('Update stage','incidents/')
 await label('Investigation note').fill('Reviewed telemetry')
 await action('Add note','incidents/')
 await capture('phase6-incidents')
 await click('Cloud Posture')
 for(const name of ['IAM','S3','CloudTrail']){
   await click('Assess '+name)
   await wait(new RegExp(name.toUpperCase()+' · demo'))
 }
 await capture('cloud-posture')
 await click('Compliance')
 await action('Run assessment','compliance/assessments')
 await capture('phase7-compliance')
 await click('Reports')
 for (const format of ['json','csv']){
   await label('Report format').selectOption(format)
   const [download]=await Promise.all([page.waitForEvent('download'), click('Download '+format.toUpperCase())])
   assert.equal(await download.failure(),null)
   assert(download.suggestedFilename().endsWith('.'+format))
 }
 await capture('phase8-reports')
 await click('Overview')
 await wait('Total alerts')
 await capture('phase1-overview')
 await click('Administration')
 await wait(/Audit log/)
 await wait(/detections.run/)
 const accounts = ['Security Analyst','Read-only Viewer'].map(role=>({role,name:'user'+randomBytes(5).toString('hex')}))
 for(const {role,name} of accounts){
   await label('Username').fill(name)
   await label('Email').fill(name+'@example.test')
   await label('New password').first().fill(password)
   await label('Role').selectOption(role)
   await action('Create user','auth/users')
   await wait(new RegExp(name+' ·'))
 }
 for(const {name,role} of accounts){
   await click('Sign out')
   await signIn(name)
   await wait(role)
   assert.equal(await button('Administration').count(),0)
   await click('Threat Monitoring')
   assert.equal(await button('Ingest CloudTrail').count(),0)
   assert.equal(await button('Run detections').count(),role==='Security Analyst'?1:0)
   const path=role==='Security Analyst'?'aws/cloudtrail/ingest':'detections/run'
   const status=await page.evaluate(async path=>(await fetch('/api/'+path,{method:'POST',headers:{Authorization:'Bearer '+sessionStorage.getItem('cloudsentinel.access_token')}})).status,path)
   assert.equal(status,403)
 }
 console.log('Browser workflow passed')
} finally {await browser.close()}

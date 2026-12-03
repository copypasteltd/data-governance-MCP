import pg from '../../apps/server/node_modules/pg/lib/index.js';
const names=['ekg_native_src_0087d4bac0764527abe0a64ddbf96a7e','ekg_native_dst_0087d4bac0764527abe0a64ddbf96a7e'];
const client=new pg.Client({connectionString:process.env.TEST_ADMIN_DATABASE_URL,connectionTimeoutMillis:5000});try{await client.connect();for(const name of names){if(!/^ekg_native_(src|dst)_[a-f0-9]{32}$/.test(name))throw new Error('Invalid owned test DB');const active=await client.query('SELECT 1 FROM pg_stat_activity WHERE datname=$1',[name]);if(active.rowCount)throw new Error('Owned database still active; cleanup refused');await client.query('DROP DATABASE IF EXISTS '+name);}
console.log(JSON.stringify({owned_databases_removed:names,active_sessions:0}));}finally{await client.end();}

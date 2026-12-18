import './preload.js'
import { startServer } from './src/server/index.js'

const port = Number(process.env.SERVER_PORT || '3456')
const host = process.env.SERVER_HOST || '0.0.0.0'

startServer(port, host)

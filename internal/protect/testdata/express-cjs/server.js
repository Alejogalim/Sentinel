'use strict'

const express = require('express')

const app = express()

app.get('/api/items', (req, res) => res.json([]))
app.use((req, res) => res.status(404).end())

app.listen(3000)

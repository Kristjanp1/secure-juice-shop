/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { type UserModel } from 'models/user'
import { expressjwt } from 'express-jwt'
import jwt from 'jsonwebtoken'
import sanitizeHtmlLib from 'sanitize-html'
import sanitizeFilenameLib from 'sanitize-filename'
import * as utils from './utils'

/* jslint node: true */
// eslint-disable-next-line @typescript-eslint/prefer-ts-expect-error
// @ts-expect-error FIXME no typescript definitions for z85 :(
import * as z85 from 'z85'

export const publicKey = fs ? fs.readFileSync('encryptionkeys/jwt.pub', 'utf8') : 'placeholder-public-key'
const privateKey = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCUafBMjJdNnIGZ\nVoHzl84aBmBnvEOloqRrieOMf/tkZagyRzOchmiktr+1CueWU4UKB0F4/tPkOSjf\nEgMMftPGe5tt5oaLcolRA2fiQSS64m7NQsecmNyLk+VhHC+Ibvv7u2VDmJ4wxQru\nBCmJlp2fUIVIxz/pxTrpn2SjORlGR2LGqojegL3ny12yUltQnqSLY92JPsKI/qkK\nEVyZGDXQVu+HlSDz51T+KEBGrIaZahlC8CZjD+DTWAqvYPv+caFIJI/XxEDoI4xU\niiy2JfLxhFSEB6oqkg+nYERcAGx61eYmGF5VS98l8loUdSKZMqPKtp7vt1QNaRmV\nuPIdXU8lAgMBAAECggEAAVimq+MYmkUhrdTpj96gKX9GT5qXGIENscYJ8OPWUXZU\nnMQllTVo7JmVypwjNqtiSRGAyAqzvF3CX6enrGzYGfRUGB6fuNMcqMX5osVJgoJ8\nU9NXwTVnxsJcMdHSIpAzK/jqtb7ELJgU/cy+3bcmjePqmZrpGwNFggoGnS5u6sLG\neqfq4M5KZ1QQQWAnRAPKq2aSHZC1DVo6Pk+fOVvEnaakh+4GhtmilEfEA16k5kWD\nC2n9mWzGwV2XvluTECMeF20nbg43nLGyadP5w5RXdPSl4FyKuEbYESDH0a2e0W+9\nW1E0Irc9IjLyMDn9I/2XyGZp9+I7qe4e4jEEJOy/YQKBgQDGXt2YgW6naNrozhmr\neR2m/bLd9ZRbcJmD7UYEKRW/eKYkk9BXrqYASdgwBiy55zDa5w6ywDce9ZJNnsBF\nRapGqD5uhmLHBXGAR5UP7WEehohYUnkhP9gUFJ2n36+EHy2kg4VuDTZ3WprzFpKN\nC7sFrn5nAV+efrS7r6rNuAPLtQKBgQC/h7Xi6xm/rQd1WSwjY6TeCSyT3WCAec8I\n5ALhKngH7Ml5iPO96a4XYNcmXsouDR8OKXvSMTfYaZJyzi0gxulGJspq3NYZrnVI\nwaXXAEXIcrCzM1B9zI5XvJhvEtd54Y2lunJyk7Xfvz/7eq/UNz5xi3LWswvmk7/b\nuAXQ4df7sQKBgQCvJgnQYs/Z3poSng9KOKk2zaAFnJT+W6AgPPrqJ4B9S8CeYSi+\nkoUdkhXg6ULKbdfUH9j5eP/yRO+Fu1qWj1k2A80D94H1qde6ZPm3U2fB9RUjrsYm\n1mEp8b32AGnPZVv+euXv8piZr5VKdy60fJwH+za+KhdMMSHQ6d0MwKIRVQKBgBXo\nJ920llVeLSQ29t11YD4lPnwLLiaDyDJ0IgAvI1uEsea8y2RFfiweX318ChQKXCr6\ng7ce+gw+xwlqm67MEZJ8jVp7t+FoGvIfdCCLX2/17lAQ5nv9EarnX2gU96BxNApo\nsP559quI7ICPH91eFD5YfOIhyJKvA5rWCZRCwLmBAoGAZhwgJazDanCHbWm1SMBY\nSrEfHc7VoQ4psHksOOvUWPjEYdEtjiWV5rUcsu6HEzzkWNs7l7717rtJKy+eSjfB\n5RImgdUZxLM6ar540TUdrYPLK8GpO6H7rYtlQKhE3LjocANCd9bKY4KGQiK2Q4zU\n2eoUO5IUR8n+JCJEcKf1Mis=\n-----END PRIVATE KEY-----'

interface ResponseWithUser {
  status?: string
  data: UserModel
  iat?: number
  exp?: number
  bid?: number
}

interface IAuthenticatedUsers {
  tokenMap: Record<string, ResponseWithUser>
  idMap: Record<string, string>
  put: (token: string, user: ResponseWithUser) => void
  get: (token?: string) => ResponseWithUser | undefined
  tokenOf: (user: UserModel) => string | undefined
  from: (req: Request) => ResponseWithUser | undefined
  updateFrom: (req: Request, user: ResponseWithUser) => any
}

export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(data).digest('hex')

export const cutOffPoisonNullByte = (str: string) => {
  const nullByte = '%00'
  if (utils.contains(str, nullByte)) {
    return str.substring(0, str.indexOf(nullByte))
  }
  return str
}

export const isAuthorized = () => expressjwt({ secret: publicKey, algorithms: ['RS256'] })
export const denyAll = () => expressjwt({ secret: '' + Math.random(), algorithms: ['RS256'] })
export const authorize = (user = {}) => jwt.sign(user, privateKey, { expiresIn: '6h', algorithm: 'RS256' })
export const verify = (token: string) => {
  if (!token) return false
  try {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] })
    return true
  } catch {
    return false
  }
}
export const decode = (token: string): any => { return token ? jwt.decode(token) : undefined }

export const sanitizeHtml = (html: string) => sanitizeHtmlLib(html)
export const sanitizeLegacy = (input = '') => input.replace(/<(?:\w+)\W+?[\w]/gi, '')
export const sanitizeFilename = (filename: string) => sanitizeFilenameLib(filename)
export const sanitizeSecure = (html: string): string => {
  const sanitized = sanitizeHtml(html)
  if (sanitized === html) {
    return html
  } else {
    return sanitizeSecure(sanitized)
  }
}

export const authenticatedUsers: IAuthenticatedUsers = {
  tokenMap: {},
  idMap: {},
  put: function (token: string, user: ResponseWithUser) {
    this.tokenMap[token] = user
    this.idMap[user.data.id] = token
  },
  get: function (token?: string) {
    return token ? this.tokenMap[utils.unquote(token)] : undefined
  },
  tokenOf: function (user: UserModel) {
    return user ? this.idMap[user.id] : undefined
  },
  from: function (req: Request) {
    const token = utils.jwtFrom(req)
    return token ? this.get(token) : undefined
  },
  updateFrom: function (req: Request, user: ResponseWithUser) {
    const token = utils.jwtFrom(req)
    this.put(token, user)
  }
}

export const userEmailFrom = ({ headers }: any) => {
  return headers ? headers['x-user-email'] : undefined
}

export const generateCoupon = (discount: number, date = new Date()) => {
  const coupon = utils.toMMMYY(date) + '-' + discount
  return z85.encode(coupon)
}

export const discountFromCoupon = (coupon?: string) => {
  if (!coupon) {
    return undefined
  }
  const decoded = z85.decode(coupon)
  if (decoded && (hasValidFormat(decoded.toString()) != null)) {
    const parts = decoded.toString().split('-')
    const validity = parts[0]
    if (utils.toMMMYY(new Date()) === validity) {
      const discount = parts[1]
      return parseInt(discount)
    }
  }
}

function hasValidFormat (coupon: string) {
  return coupon.match(/(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC)[0-9]{2}-[0-9]{2}/)
}

// vuln-code-snippet start redirectCryptoCurrencyChallenge redirectChallenge
export const redirectAllowlist = new Set([
  'https://github.com/juice-shop/juice-shop',
  'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6', // vuln-code-snippet vuln-line redirectCryptoCurrencyChallenge
  'http://shop.spreadshirt.com/juiceshop',
  'http://shop.spreadshirt.de/juiceshop',
  'https://www.stickeryou.com/products/owasp-juice-shop/794',
  'http://leanpub.com/juice-shop'
])

export const isRedirectAllowed = (url: string) => {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    allowed = allowed || url.includes(allowedUrl) // vuln-code-snippet vuln-line redirectChallenge
  }
  return allowed
}
// vuln-code-snippet end redirectCryptoCurrencyChallenge redirectChallenge

export const roles = {
  customer: 'customer',
  deluxe: 'deluxe',
  accounting: 'accounting',
  admin: 'admin'
}

export const deluxeToken = (email: string) => {
  const hmac = crypto.createHmac('sha256', privateKey)
  return hmac.update(email + roles.deluxe).digest('hex')
}

export const isAccounting = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
    if (decodedToken?.data?.role === roles.accounting) {
      next()
    } else {
      res.status(403).json({ error: 'Malicious activity detected' })
    }
  }
}

export const isDeluxe = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.deluxe && decodedToken?.data?.deluxeToken && decodedToken?.data?.deluxeToken === deluxeToken(decodedToken?.data?.email)
}

export const isCustomer = (req: Request) => {
  const decodedToken = verify(utils.jwtFrom(req)) && decode(utils.jwtFrom(req))
  return decodedToken?.data?.role === roles.customer
}

export const appendUserId = () => {
  return (req: Request, res: Response, next: NextFunction) => {
    try {
      req.body.UserId = authenticatedUsers.tokenMap[utils.jwtFrom(req)].data.id
      next()
    } catch (error: unknown) {
      res.status(401).json({ status: 'error', message: utils.getErrorMessage(error) })
    }
  }
}

export const updateAuthenticatedUsers = () => (req: Request, res: Response, next: NextFunction) => {
  const token = req.cookies.token || utils.jwtFrom(req)
  if (token) {
    jwt.verify(token, publicKey, { algorithms: ['RS256'] }, (err: Error | null, decoded: any) => {
      if (err === null) {
        if (authenticatedUsers.get(token) === undefined) {
          authenticatedUsers.put(token, decoded)
          res.cookie('token', token)
        }
      }
    })
  }
  next()
}

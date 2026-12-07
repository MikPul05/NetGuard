import axios from 'axios';
import { getToken } from './token.js';

const api = axios.create({
    baseURL: '/api'
});

// send the admin token (if logged in) with every request
api.interceptors.request.use((config) => {
    const token = getToken();
    if (token) config.headers.Authorization = `Bearer ${token}`;
    return config;
});

export default api;

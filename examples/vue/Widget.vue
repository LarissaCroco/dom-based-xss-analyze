<script setup lang="ts">
import DOMPurify from 'dompurify';

const bio = window.location.hash;
const safeBio = DOMPurify.sanitize(bio);
</script>

<template>
  <div>
    <!-- sast-expect-vulnerability -->
    <span v-html="bio"></span>
    <!-- sast-expect-safe -->
    <span v-html="safeBio"></span>
  </div>
</template>

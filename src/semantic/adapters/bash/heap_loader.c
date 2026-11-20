/* SPDX-License-Identifier: MIT */
/* Temporary loader for an owned fresh semantic target only. Allocations use target libc. */
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
__attribute__((visibility("default")))
void **bash_heap_load(const char *path) {
 FILE *f=fopen(path,"rb"); if(!f)return NULL;
 unsigned char magic[8];uint64_t n=0,total=0;
 if(fread(magic,1,8,f)!=8 || memcmp(magic,"BASHIMP1",8) || fread(&n,8,1,f)!=1 || n>500000){fclose(f);return NULL;}
 void **p=calloc(n+1,sizeof(void*));if(!p){fclose(f);return NULL;}
 p[0]=(void*)(uintptr_t)n;
 uint64_t i;
 for(i=1;i<=n;i++) {
  uint64_t size;
  if(fread(&size,8,1,f)!=1 || !size || size>16777216 || total+size>536870912)break;
  total+=size;p[i]=calloc(1,size);
  if(!p[i] || fread(p[i],1,size,f)!=size)break;
 }
 if(i<=n || fgetc(f)!=EOF){for(uint64_t k=1;k<=n;k++)free(p[k]);free(p);p=NULL;}
 fclose(f);return p;
}

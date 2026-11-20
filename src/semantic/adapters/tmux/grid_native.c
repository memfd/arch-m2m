/* SPDX-License-Identifier: MIT AND ISC
 * Temporary native tmux3.8 grid constructor/getter bridge.
 * Struct declarations follow tmux.h, Copyright (c) 2007 Nicholas Marriott
 * <nicholas.marriott@gmail.com>.
 * Permission to use, copy, modify, and distribute this software for any purpose
 * with or without fee is hereby granted, provided that the above copyright
 * notice and this permission notice appear in all copies.
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS, WHETHER IN AN ACTION
 * OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * Every persistent allocation and callback belongs to target libc/tmux.
 * The Python importer must validate the exact ELF/ABI before loading this file,
 * and dlclose it before making the target instance available.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

struct utf8_data { unsigned char data[32], have, size, width; };
struct grid_cell { struct utf8_data data; uint16_t attr; unsigned char flags; int fg,bg,us; unsigned link; };
struct grid_cell_entry { union { unsigned offset; struct { unsigned char attr,fg,bg,data; } data; }; unsigned char flags; } __attribute__((packed));
struct grid_extd_entry { unsigned data; uint16_t attr; unsigned char flags; int fg,bg,us; unsigned link; } __attribute__((packed));
struct osc133_data { uint16_t prompt_col,cmd_col,out_start_col,out_end_col; unsigned char exit_status; };
struct grid_line { struct grid_cell_entry *celldata; struct grid_extd_entry *extddata; uint16_t cellused,cellsize; unsigned extdsize,time; struct osc133_data osc133_data; uint16_t flags; };
struct grid { int flags; unsigned sx,sy,hscrolled,hsize,hlimit,scroll_added,scroll_collected,scroll_generation; struct grid_line *linedata; };
struct sem_grid_api {
 void (*screen_init)(void *,unsigned,unsigned,unsigned);
 void (*screen_free)(void *);
 void (*set_cell)(struct grid *,unsigned,unsigned,const struct grid_cell *);
 void (*get_cell)(struct grid *,unsigned,unsigned,struct grid_cell *);
};
struct sem_grid_result { unsigned status,count,failed_grid,failed_row,failed_cell,reserved; uint64_t rows,cells; struct grid **grids; };
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__,"Explicit x86-64 ABI profile");
_Static_assert(sizeof(struct grid_cell)==56,"grid_cell ABI");
_Static_assert(sizeof(struct grid_line)==40,"grid_line ABI");
_Static_assert(sizeof(struct grid)==48,"grid ABI");
_Static_assert(sizeof(struct grid_extd_entry)==23,"extended cell ABI");
_Static_assert(offsetof(struct grid_line,flags)==38,"row flags ABI");
_Static_assert(sizeof(struct sem_grid_result)==48,"result ABI");

static int rd(gzFile f,void *p,unsigned n) { return gzread(f,p,n)==(int)n?0:-1; }
static int wr(gzFile f,const void *p,unsigned n) { return gzwrite(f,p,n)==(int)n?0:-1; }
static struct grid *create(struct sem_grid_api *api,unsigned sx,unsigned sy,unsigned limit) {
 _Alignas(8) unsigned char screen[232]={0};
 api->screen_init(screen,sx,sy,limit);
 struct grid *g=*(struct grid **)(screen+32);
 *(struct grid **)(screen+32)=calloc(1,sizeof *g);
 if(!*(struct grid **)(screen+32))return NULL;
 api->screen_free(screen);return g;
}
void semantic_tmux38_free_grid(struct grid *g,struct sem_grid_api *api) {
 _Alignas(8) unsigned char screen[232]={0};
 *(struct grid **)(screen+32)=g;api->screen_free(screen);
}
static int same(const struct grid_cell *a,const struct grid_cell *b) {
 return a->attr==b->attr && a->flags==b->flags && a->fg==b->fg && a->bg==b->bg &&
  a->us==b->us && a->link==b->link && a->data.size==b->data.size &&
  a->data.width==b->data.width && !memcmp(a->data.data,b->data.data,a->data.size);
}
int semantic_tmux38_import(const char *path,struct sem_grid_api *api,struct sem_grid_result *result) {
 gzFile f=NULL;unsigned char magic[8],*data=NULL;unsigned count,h[10],r[5];int rc=-1;
 memset(result,0,sizeof *result);result->status=1;
 if(!(f=gzopen(path,"rb")))goto end;
 if(rd(f,magic,8)||memcmp(magic,"TMX38S1\0",8)||rd(f,&count,4)||!count||count>8192)goto end;
 result->grids=calloc(count,sizeof *result->grids);if(!result->grids)goto end;
 for(unsigned i=0;i<count;i++) {
  result->failed_grid=i;
  if(rd(f,h,sizeof h)||h[0]!=i||!h[2]||h[2]>65535||!h[3]||h[3]>65535||h[5]>h[6]||h[5]>2000000-h[3])goto end;
  struct grid *g=create(api,h[2],h[3],h[6]);if(!g)goto end;
  result->grids[i]=g;result->count=i+1;
  void *lines=realloc(g->linedata,((size_t)h[3]+h[5])*sizeof *g->linedata);if(!lines)goto end;
  g->linedata=lines;memset(g->linedata,0,((size_t)h[3]+h[5])*sizeof *g->linedata);
  g->flags=h[1];g->hscrolled=h[4];g->hsize=h[5];g->scroll_added=h[7];g->scroll_collected=h[8];g->scroll_generation=h[9];
  for(unsigned y=0;y<h[3]+h[5];y++) {
   uint16_t osc[4];unsigned char exit_status;unsigned length;
   result->failed_row=y;
   if(rd(f,r,sizeof r)||r[0]!=y||r[1]>r[2]||r[2]>65535||r[3]>65535||rd(f,osc,sizeof osc)||rd(f,&exit_status,1)||rd(f,&length,4)||length>65535*53u)goto end;
   data=malloc(length?length:1);if(!data||rd(f,data,length))goto end;
   unsigned position=0;
   for(unsigned x=0;x<r[2];x++) {
    struct grid_cell cell={0},actual={0};unsigned char *p=data+position;
    result->failed_cell=x;
    if(position+21>length||p[16]>32||position+21+p[16]>length)goto end;
    memcpy(&cell.attr,p,2);cell.flags=p[2];memcpy(&cell.fg,p+3,4);memcpy(&cell.bg,p+7,4);memcpy(&cell.us,p+11,4);
    cell.data.width=p[15];cell.data.have=cell.data.size=p[16];memcpy(&cell.link,p+17,4);if(cell.link)goto end;
    memcpy(cell.data.data,p+21,cell.data.size);
    if(cell.flags&128) {
     if(cell.data.width>32||cell.data.size!=cell.data.width)goto end;
     for(unsigned n=0;n<cell.data.size;n++)if(cell.data.data[n]!=' ')goto end;
    } else if(cell.data.width>2)goto end;
    if(cell.data.size==0||cell.data.width==0) { struct grid_cell seed=cell;seed.attr|=256;api->set_cell(g,x,y,&seed); }
    api->set_cell(g,x,y,&cell);
    if(cell.flags&64) { struct grid_cell_entry *entry=&g->linedata[y].celldata[x];if(entry->flags&8)g->linedata[y].extddata[entry->offset].flags|=64;else entry->flags|=64; }
    api->get_cell(g,x,y,&actual);if(!same(&cell,&actual)){result->status=2;goto end;}
    position+=21+cell.data.size;result->cells++;
   }
   if(position!=length)goto end;
   free(data);data=NULL;
   struct grid_line *line=&g->linedata[y];line->cellused=r[1];line->cellsize=r[2];line->flags=(r[3]&~2u)|(line->flags&2u);line->time=r[4];
   line->osc133_data.prompt_col=osc[0];line->osc133_data.cmd_col=osc[1];line->osc133_data.out_start_col=osc[2];line->osc133_data.out_end_col=osc[3];line->osc133_data.exit_status=exit_status;
   result->rows++;
  }
 }
 if(gzgetc(f)!=-1)goto end;
 result->status=0;rc=0;
end:free(data);if(f)gzclose(f);return rc;
}

int semantic_tmux38_export(const char *path,struct sem_grid_api *api,struct sem_grid_result *result) {
 gzFile f=gzopen(path,"wb3");unsigned char *data=NULL;int rc=-1;
 if(!f)return -1;
 if(wr(f,"TMX38S1\0",8)||wr(f,&result->count,4))goto end;
 for(unsigned i=0;i<result->count;i++) {
  struct grid *g=result->grids[i];unsigned h[10]={i,g->flags,g->sx,g->sy,g->hscrolled,g->hsize,g->hlimit,g->scroll_added,g->scroll_collected,g->scroll_generation};
  if(wr(f,h,sizeof h))goto end;
  for(unsigned y=0;y<g->hsize+g->sy;y++) {
   struct grid_line *line=&g->linedata[y];unsigned r[5]={y,line->cellused,line->cellsize,line->flags&~2u,line->time};
   uint16_t osc[4]={line->osc133_data.prompt_col,line->osc133_data.cmd_col,line->osc133_data.out_start_col,line->osc133_data.out_end_col};
   unsigned length=0;data=malloc((size_t)line->cellsize*53+1);if(!data)goto end;
   for(unsigned x=0;x<line->cellsize;x++) {
    struct grid_cell cell;api->get_cell(g,x,y,&cell);if(cell.data.size>32||cell.link)goto end;unsigned char *p=data+length;
    memcpy(p,&cell.attr,2);p[2]=cell.flags;memcpy(p+3,&cell.fg,4);memcpy(p+7,&cell.bg,4);memcpy(p+11,&cell.us,4);
    p[15]=cell.data.width;p[16]=cell.data.size;memcpy(p+17,&cell.link,4);memcpy(p+21,cell.data.data,cell.data.size);length+=21+cell.data.size;
   }
   if(wr(f,r,sizeof r)||wr(f,osc,sizeof osc)||wr(f,&line->osc133_data.exit_status,1)||wr(f,&length,4)||wr(f,data,length))goto end;
   free(data);data=NULL;
  }
 }
 rc=0;
end:free(data);gzclose(f);return rc;
}
